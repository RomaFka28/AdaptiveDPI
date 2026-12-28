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
use adpi_model::{PacketAddr, PacketDirection, PacketRecord};
use adpi_packet::{fix_ipv4_checksum, fix_tcp_checksum};
use adpi_win::binding::{self, Address, AddressBody, Bool, DataNetwork, Handle, Layer, Param};
use adpi_win::divert::{
    effective_queue_length, filter_cstring, win32_reason, AdapterStats, DivertError,
    WinDivertBinding, WindowsPacketSource, MAX_DIRECT_DRAIN, NO_WIN32_CODE,
};
use adpi_win::filter::{build_filter, build_legacy_filter};
use adpi_win::metrics::{CLOSE_TIMEOUT_METRIC, LOST_PACKET_METRIC, SHUTDOWN_FAILURE_METRIC};
use adpi_win::watchdog::DEFAULT_FAILURE_LIMIT;

/// Значение handle, которое возвращает mock: не null и не INVALID_HANDLE_VALUE.
const MOCK_HANDLE: usize = 0x1000;

/// Код, который mock кладёт в `GetLastError`, если план не задаёт другой.
///
/// `ERROR_ACCESS_DENIED` — самый частый отказ WinDivert: драйверу нужны права
/// администратора.
const DEFAULT_FAIL_CODE: u32 = 5;

/// `ERROR_INVALID_PARAMETER`: им отвечает `WinDivertSetParam` на значение вне
/// `WINDIVERT_PARAM_QUEUE_LENGTH_MIN..=WINDIVERT_PARAM_QUEUE_LENGTH_MAX`.
const ERROR_INVALID_PARAMETER: u32 = 87;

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
    Send(SentPacket),
    /// Остановка handle.
    Shutdown(i32),
    /// Закрытие handle.
    Close,
    /// Чтение `GetLastError` сразу после сбоя.
    GetLastError,
}

/// Полное описание пакета, которое адаптер передал в `WinDivertSend`.
///
/// Mock снимает все поля адреса, чтобы тест проверял, что метаданные захвата
/// (направление, путь, индексы, время) доходят до драйвера целиком, а не
/// только те флаги, которые удобно было проверить первыми.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SentPacket {
    /// Байты пакета.
    bytes: Vec<u8>,
    /// Время захвата из адреса.
    timestamp: i64,
    /// Слой WinDivert.
    layer: Layer,
    /// Событие WinDivert.
    event: i32,
    /// Флаг Sniffed.
    sniffed: bool,
    /// Флаг Outbound.
    outbound: bool,
    /// Флаг Loopback.
    loopback: bool,
    /// Флаг Impostor.
    impostor: bool,
    /// Флаг IPv6.
    ipv6: bool,
    /// Флаг IPChecksum.
    ip_checksum: bool,
    /// Флаг TCPChecksum.
    tcp_checksum: bool,
    /// Флаг UDPChecksum.
    udp_checksum: bool,
    /// Индекс интерфейса.
    if_idx: u32,
    /// Индекс суб-интерфейса.
    sub_if_idx: u32,
    /// Зарезервированное поле адреса.
    reserved2: u32,
}

/// План ответов mock'а.
#[derive(Clone)]
struct Plan {
    /// Значение handle при успешном open.
    handle: usize,
    /// `WinDivertOpen` возвращает ошибку.
    open_fails: bool,
    /// `WinDivertOpen` отвергает только суженный M7-фильтр.
    narrow_filter_fails: bool,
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
    /// `WinDivertShutdown` возвращает FALSE.
    shutdown_fails: bool,
    /// Код, который mock кладёт в `GetLastError` при сбое.
    fail_code: u32,
}

impl Plan {
    const fn new() -> Self {
        Self {
            handle: MOCK_HANDLE,
            open_fails: false,
            narrow_filter_fails: false,
            version: (2, 2),
            version_fails: false,
            set_param_fails: false,
            recv_queue: VecDeque::new(),
            recv_failures: 0,
            send_failures: 0,
            fail_recv_forever: false,
            fail_send_forever: false,
            shutdown_fails: false,
            fail_code: DEFAULT_FAIL_CODE,
        }
    }
}

/// Общее состояние mock'а.
struct Mock {
    /// Журнал вызовов в порядке выполнения.
    events: Vec<Event>,
    /// План ответов.
    plan: Plan,
    /// Текущее значение `GetLastError`.
    ///
    /// Как и настоящий поток Win32, mock перезаписывает его при каждом
    /// следующем вызове: успешный вызов обнуляет код, неудачный ставит
    /// `plan.fail_code`. Адаптер обязан прочитать код до любого другого
    /// вызова, иначе тест увидит 0.
    last_error: u32,
}

static MOCK: Mutex<Mock> = Mutex::new(Mock {
    events: Vec::new(),
    plan: Plan::new(),
    last_error: 0,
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
    state.last_error = 0;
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
    let narrow = filter.contains("tcp.PayloadLength");
    let mut state = mock();
    state.events.push(Event::Open {
        layer,
        priority,
        flags,
        filter,
    });
    if state.plan.open_fails || (state.plan.narrow_filter_fails && narrow) {
        state.last_error = state.plan.fail_code;
        return usize::MAX as Handle;
    }
    state.last_error = 0;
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
    let planned_failure = if state.plan.fail_recv_forever {
        true
    } else if state.plan.recv_failures > 0 {
        state.plan.recv_failures -= 1;
        true
    } else {
        false
    };
    if planned_failure {
        state.last_error = state.plan.fail_code;
        return binding::FALSE;
    }
    let Some((bytes, address)) = state.plan.recv_queue.pop_front() else {
        // Настоящий драйвер заблокировал бы вызов, но mock сообщает сбой,
        // чтобы тест не завис.
        state.last_error = state.plan.fail_code;
        return binding::FALSE;
    };
    if bytes.len() > packet_len as usize {
        state.last_error = state.plan.fail_code;
        return binding::FALSE;
    }
    // SAFETY: адаптер передал буфер длиной не меньше bytes.len() и валидные
    // out-указатели recv_len и addr; они живут до возврата из вызова.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), packet.cast::<u8>(), bytes.len());
        *recv_len = bytes.len() as u32;
        *addr = address;
    }
    state.last_error = 0;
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
    // SAFETY: адаптер открывает handle на слое NETWORK, поэтому WinDivert
    // заполняет вариант Network; mock читает его как обычный тест адаптера.
    let network = unsafe { address.body.network };

    let mut state = mock();
    state.events.push(Event::Send(SentPacket {
        bytes,
        timestamp: address.timestamp,
        layer: address.layer(),
        event: address.event(),
        sniffed: address.sniffed(),
        outbound: address.outbound(),
        loopback: address.loopback(),
        impostor: address.impostor(),
        ipv6: address.is_ipv6(),
        ip_checksum: address.ip_checksum(),
        tcp_checksum: address.tcp_checksum(),
        udp_checksum: address.udp_checksum(),
        if_idx: network.if_idx,
        sub_if_idx: network.sub_if_idx,
        reserved2: address.reserved2,
    }));
    if state.plan.fail_send_forever {
        state.last_error = state.plan.fail_code;
        return binding::FALSE;
    }
    if state.plan.send_failures > 0 {
        state.plan.send_failures -= 1;
        state.last_error = state.plan.fail_code;
        return binding::FALSE;
    }
    // SAFETY: адаптер передал валидный out-указатель send_len.
    unsafe {
        *send_len = packet_len;
    }
    state.last_error = 0;
    binding::TRUE
}

extern "C" fn mock_shutdown(_handle: Handle, how: i32) -> Bool {
    let mut state = mock();
    state.events.push(Event::Shutdown(how));
    // Настоящий Win32-вызов перезаписал бы GetLastError — тест ловит адаптер,
    // который читает код уже после shutdown/close.
    state.last_error = 0;
    if state.plan.shutdown_fails {
        return binding::FALSE;
    }
    binding::TRUE
}

extern "C" fn mock_close(_handle: Handle) -> Bool {
    let mut state = mock();
    state.events.push(Event::Close);
    state.last_error = 0;
    binding::TRUE
}

extern "C" fn mock_set_param(_handle: Handle, param: Param, value: u64) -> Bool {
    let mut state = mock();
    state.events.push(Event::SetParam { param, value });
    let queue_length_out_of_range = param == binding::param::QUEUE_LENGTH
        && !(binding::param_range::QUEUE_LENGTH_MIN..=binding::param_range::QUEUE_LENGTH_MAX)
            .contains(&value);
    if queue_length_out_of_range {
        // Настоящий WinDivertSetParam отвечает FALSE и ERROR_INVALID_PARAMETER
        // на значение вне WINDIVERT_PARAM_QUEUE_LENGTH_MIN..=..._MAX.
        state.last_error = ERROR_INVALID_PARAMETER;
        return binding::FALSE;
    }
    if state.plan.set_param_fails {
        state.last_error = state.plan.fail_code;
        return binding::FALSE;
    }
    state.last_error = 0;
    binding::TRUE
}

extern "C" fn mock_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let mut state = mock();
    state.events.push(Event::GetParam(param));
    if state.plan.version_fails {
        state.last_error = state.plan.fail_code;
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
    state.last_error = 0;
    binding::TRUE
}

extern "system" fn mock_get_last_error() -> u32 {
    let mut state = mock();
    state.events.push(Event::GetLastError);
    state.last_error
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
        mock_get_last_error,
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

/// Адрес захваченного пакета: сетевой слой, входящий.
fn inbound_address(timestamp: i64) -> Address {
    Address {
        timestamp,
        flags: 0,
        reserved2: 0,
        body: AddressBody {
            network: DataNetwork {
                if_idx: 7,
                sub_if_idx: 0,
            },
        },
    }
}

#[test]
fn a_rejected_narrow_filter_falls_back_to_the_legacy_capture() {
    let _serial = reset();
    {
        let mut state = mock();
        state.plan.narrow_filter_fails = true;
        state.plan.fail_code = 87;
    }

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("legacy fallback opens");

    assert_eq!(source.filter(), build_legacy_filter(&config));
    let state = mock();
    let opens: Vec<&str> = state
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Open { filter, .. } => Some(filter.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(opens.len(), 2, "the narrow filter is retried once");
    assert!(opens[0].contains("PayloadLength"));
    assert_eq!(opens[1], build_legacy_filter(&config));
}

#[test]
fn open_failure_access_denied_does_not_fall_back_to_legacy() {
    let _serial = reset();
    {
        let mut state = mock();
        state.plan.narrow_filter_fails = true;
        state.plan.fail_code = 5;
    }

    let config = ServiceConfig::default();
    let err = WindowsPacketSource::open(mock_binding(), &config).expect_err("must fail fast");
    assert_eq!(err, DivertError::Open { code: 5 });

    let state = mock();
    let opens: Vec<&str> = state
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Open { filter, .. } => Some(filter.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        opens.len(),
        1,
        "access denied must not retry with legacy filter"
    );
}

fn sends(events: &[Event]) -> Vec<SentPacket> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Send(packet) => Some(packet.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn open_configures_handle_then_recv_send_and_idempotent_close() {
    let _serial = reset();
    let packet = tcp_packet(443, b"\x16\x03\x01");
    {
        let mut state = mock();
        state.plan.recv_queue.push_back((
            packet.clone(),
            capture_address(
                11,
                binding::address_flag::IP_CHECKSUM | binding::address_flag::TCP_CHECKSUM,
            ),
        ));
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
    assert_eq!(captured.bytes(), packet.as_slice());
    assert_eq!(captured.addr.direction, PacketDirection::Outbound);
    assert_eq!(captured.addr.if_idx, 7);
    assert_eq!(captured.addr.timestamp, 11);

    let mut sink = source.sink();
    PacketSink::send(&mut sink, &captured).expect("send");

    {
        let state = mock();
        let sends = sends(&state.events);
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0].bytes, packet);
        assert_eq!(sends[0].timestamp, 11, "capture time is preserved");
        assert_eq!(sends[0].if_idx, 7, "interface index is preserved");
        assert_eq!(sends[0].sub_if_idx, 0);
        assert!(sends[0].outbound);
        assert!(!sends[0].impostor);
        assert!(!sends[0].loopback);
        assert!(!sends[0].sniffed);
        assert!(sends[0].ip_checksum);
        assert!(sends[0].tcp_checksum);
        assert!(!sends[0].udp_checksum);
        let recv_pos = state
            .events
            .iter()
            .position(|event| matches!(event, Event::Recv))
            .expect("recv");
        let send_pos = state
            .events
            .iter()
            .position(|event| matches!(event, Event::Send(_)))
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
    assert_eq!(packet.bytes(), real.as_slice());

    let stats = source.stats();
    assert_eq!(stats.captured, 3);
    assert_eq!(stats.direct, 2);

    let state = mock();
    let order: Vec<&Event> = state
        .events
        .iter()
        .filter(|event| matches!(event, Event::Recv | Event::Send(_)))
        .collect();
    assert_eq!(order.len(), 5, "recv, send, recv, send, recv");
    assert!(matches!(order[0], Event::Recv));
    assert!(matches!(
        order[1],
        Event::Send(SentPacket { impostor: true, .. })
    ));
    assert!(matches!(order[2], Event::Recv));
    assert!(
        matches!(
            order[3],
            Event::Send(SentPacket {
                impostor: false,
                outbound: true,
                ..
            })
        ),
        "loopback packet keeps outbound direction"
    );
    assert!(matches!(order[4], Event::Recv));

    let direct = sends(&state.events);
    assert_eq!(direct[0].bytes, impostor);
    assert_eq!(direct[1].bytes, loopback);
}

#[test]
fn inbound_packets_reach_the_pipeline_without_adapter_direct_send() {
    let _serial = reset();
    let packet = tcp_packet(443, b"\x16\x03\x03\x00\x00");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((packet.clone(), inbound_address(21)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("inbound packet");

    assert_eq!(captured.bytes(), packet.as_slice());
    assert_eq!(captured.addr.direction, PacketDirection::Inbound);
    let stats = source.stats();
    assert_eq!(stats.captured, 1);
    assert_eq!(
        stats.direct, 0,
        "inbound evidence must go through the pipeline and the same handle, not an adapter-direct send"
    );

    let mut sink = source.sink();
    PacketSink::send(&mut sink, &captured).expect("send");
    let state = mock();
    let sent = sends(&state.events);
    assert_eq!(
        sent.len(),
        1,
        "the pipeline reinjects the inbound packet once"
    );
    assert_eq!(sent[0].bytes, packet);
    assert!(!sent[0].outbound);
    assert_eq!(sent[0].if_idx, 7);
}

#[test]
fn close_reinjects_an_in_flight_inbound_packet_instead_of_dropping_it() {
    let _serial = reset();
    let packet = tcp_packet(443, b"\x16\x03\x03\x00\x00");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((packet.clone(), inbound_address(31)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("inbound packet");
    assert_eq!(captured.bytes(), packet.as_slice());
    assert_eq!(captured.addr.direction, PacketDirection::Inbound);

    // The packet is still in flight: the pipeline has not sent it yet. Close
    // must reinject the loss-tracking copy instead of dropping it.
    source.close();

    let stats = source.stats();
    assert_eq!(stats.captured, 1);
    assert_eq!(stats.sent, 0);
    assert_eq!(
        stats.reinjected_on_close, 1,
        "an in-flight inbound packet must be reinjected on close"
    );
    assert_eq!(stats.lost_after_close, 0);

    let state = mock();
    let sent = sends(&state.events);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].bytes, packet);
    assert!(!sent[0].outbound);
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
    assert_eq!(held.bytes(), first.as_slice());

    // Второй пакет не помещается в очередь in-flight и уходит direct, после
    // чего mock сообщает, что пакетов больше нет.
    assert_eq!(
        source.recv(),
        Err(DivertError::Recv {
            code: DEFAULT_FAIL_CODE
        })
    );

    let stats = source.stats();
    assert_eq!(stats.captured, 2);
    assert_eq!(stats.direct, 1);

    let state = mock();
    let direct = sends(&state.events);
    assert_eq!(direct.len(), 1);
    assert_eq!(direct[0].bytes, second);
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
    assert_eq!(held.bytes(), first.as_slice());
    assert_eq!(
        source.recv(),
        Err(DivertError::Recv {
            code: DEFAULT_FAIL_CODE
        })
    );

    assert_eq!(source.stats().direct, 1);
    assert_eq!(
        counter.queue_drops(),
        0,
        "a packet reinjected direct after the queue limit is not lost"
    );
}

#[test]
fn a_failed_overflow_direct_send_counts_one_queue_drop() {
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
        // The overflow packet is reinjected direct, but the driver rejects it.
        // The packet is already removed from the ordinary path, so this is a
        // real loss and must not disappear silently.
        state.plan.send_failures = 1;
    }

    let mut config = ServiceConfig::default();
    config.queue.capacity = 1;
    let counter = Arc::new(CountingMetrics::default());
    let mut source =
        WindowsPacketSource::open_with_metrics(mock_binding(), &config, counter.clone())
            .expect("open");

    let held = source.recv().expect("recv").expect("first packet");
    assert_eq!(held.bytes(), first.as_slice());
    assert_eq!(
        source.recv(),
        Err(DivertError::Recv {
            code: DEFAULT_FAIL_CODE
        })
    );

    let stats = source.stats();
    assert_eq!(stats.captured, 2);
    assert_eq!(
        stats.direct, 0,
        "a rejected direct send is not a delivered direct packet"
    );
    assert_eq!(stats.sent, 0, "the direct send was rejected");
    assert_eq!(
        stats.lost_after_close, 1,
        "the failed direct send is a loss"
    );
    assert_eq!(
        counter.queue_drops(),
        1,
        "a failed direct overflow send must be counted as a queue drop"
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

extern "C" fn mock_recv_batch(
    _handle: Handle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    _flags: u64,
    addr: *mut Address,
    addr_len: *mut u32,
    _overlapped: *mut binding::Overlapped,
) -> Bool {
    let mut state = mock();
    state.events.push(Event::Recv);
    // SAFETY: синхронный адаптер передаёт ёмкость массива адресов в байтах.
    let capacity = unsafe { *addr_len as usize } / std::mem::size_of::<Address>();
    let mut count = 0;
    let mut offset = 0;
    while count < capacity {
        let Some((bytes, address)) = state.plan.recv_queue.pop_front() else {
            if count == 0 {
                state.last_error = DEFAULT_FAIL_CODE;
                return binding::FALSE;
            }
            break;
        };
        if bytes.is_empty() {
            break;
        }
        if bytes.len() > packet_len as usize - offset {
            state.last_error = state.plan.fail_code;
            return binding::FALSE;
        }
        // SAFETY: обе записи ограничены размером переданных адаптером буферов.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                packet.cast::<u8>().add(offset),
                bytes.len(),
            );
            addr.add(count).write(address);
        }
        offset += bytes.len();
        count += 1;
    }
    // SAFETY: адаптер передал указатели на выходные длины.
    unsafe {
        *recv_len = offset as u32;
        *addr_len = (count * std::mem::size_of::<Address>()) as u32;
    }
    state.last_error = 0;
    binding::TRUE
}

fn batch_source() -> WindowsPacketSource {
    let mut config = ServiceConfig::default();
    config.queue.batch_size = 8;
    WindowsPacketSource::open(mock_binding().with_recv_ex(mock_recv_batch), &config).unwrap()
}

#[test]
fn batch_skips_empty_result_and_delivers_packets_in_order() {
    let _serial = reset();
    mock()
        .plan
        .recv_queue
        .push_back((Vec::new(), Address::default()));
    queue_three_captures();
    let mut source = batch_source();
    let mut sink = source.sink();
    for id in 1_u8..=3 {
        let packet = source.recv().unwrap().unwrap();
        assert_eq!(packet.addr.timestamp, i64::from(id));
        assert_eq!(packet.bytes(), tcp_packet(443, &[id]));
        sink.send(&packet).unwrap();
    }
    source.close();
    let state = mock();
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Recv))
            .count(),
        2
    );
    assert_eq!(
        sends(&state.events)
            .iter()
            .map(|p| p.timestamp)
            .collect::<Vec<_>>(),
        [1, 2, 3]
    );
    drop(state);
    let stats = source.stats();
    assert_eq!(stats.captured, 3);
    assert_eq!(stats.sent, 3);
    assert_eq!(stats.reinjected_on_close, 0);
    assert_eq!(stats.lost_after_close, 0);
    assert_eq!(stats.errors, 0);
}

#[test]
fn batch_close_returns_pending_before_staged_and_counts_failure_once() {
    let _serial = reset();
    queue_three_captures();
    let mut source = batch_source();
    let first = source.recv().unwrap().unwrap();
    assert_eq!(first.addr.timestamp, 1);
    assert_eq!(source.stats().captured, 3);
    mock().plan.send_failures = 1;
    source.close();
    assert_single_shutdown_and_close(&mut source);
    let attempts = sends(&mock().events);
    assert_eq!(
        attempts.iter().map(|p| p.timestamp).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    for (packet, id) in attempts.iter().zip(1_u8..=3) {
        assert_eq!(packet.bytes, tcp_packet(443, &[id]));
    }
    let stats = source.stats();
    assert_eq!(stats.reinjected_on_close, 2);
    assert_eq!(stats.lost_after_close, 1);
    assert_eq!(stats.errors, 1);
}

fn queue_three_captures() {
    let mut state = mock();
    for id in 1_u8..=3 {
        state
            .plan
            .recv_queue
            .push_back((tcp_packet(443, &[id]), capture_address(i64::from(id), 0)));
    }
}

#[test]
fn fallback_partial_delivery_and_close_preserve_capture_order() {
    let _serial = reset();
    queue_three_captures();
    let mut source = WindowsPacketSource::open(mock_binding(), &ServiceConfig::default()).unwrap();
    let mut sink = source.sink();
    let first = source.recv().unwrap().unwrap();
    let second = source.recv().unwrap().unwrap();
    let third = source.recv().unwrap().unwrap();
    let mut modified = first.clone();
    modified.bytes_mut()[40] ^= 0xff;
    mock().plan.send_failures = 1;
    sink.send_with_fallback(&first, &modified).unwrap();

    let mut fragment = second.clone();
    fragment.bytes_mut()[40] ^= 0xff;
    sink.send(&fragment).unwrap();
    mock().plan.send_failures = 1;
    assert!(matches!(sink.send(&second), Err(DivertError::Send { .. })));
    source.close();

    let attempts = sends(&mock().events);
    let observed: Vec<_> = attempts
        .iter()
        .map(|p| (p.timestamp, p.bytes.as_slice()))
        .collect();
    assert_eq!(
        observed,
        [
            (1, modified.bytes()),
            (1, first.bytes()),
            (2, fragment.bytes()),
            (2, second.bytes()),
            (3, third.bytes()),
        ]
    );
    let stats = source.stats();
    assert_eq!(stats.captured, 3);
    assert_eq!(stats.sent, 2);
    assert_eq!(stats.errors, 2);
    assert_eq!(stats.reinjected_on_close, 1);
    assert_eq!(stats.lost_after_close, 0);
    assert_single_shutdown_and_close(&mut source);
}

#[test]
fn close_counts_only_the_rejected_capture_once() {
    let _serial = reset();
    let counter = Arc::new(CountingMetrics::default());
    let mut source = WindowsPacketSource::open_with_metrics(
        mock_binding(),
        &ServiceConfig::default(),
        counter.clone(),
    )
    .unwrap();
    queue_three_captures();
    for _ in 0..3 {
        source.recv().unwrap().unwrap();
    }
    mock().plan.send_failures = 1;
    source.close();
    assert_single_shutdown_and_close(&mut source);
    let attempts = sends(&mock().events);
    assert_eq!(
        attempts.iter().map(|p| p.timestamp).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(source.stats().reinjected_on_close, 2);
    assert_eq!(source.stats().lost_after_close, 1);
    assert_eq!(counter.queue_drops(), 1);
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
    modified.bytes_mut()[40] ^= 0xff;

    let mut sink = source.sink();
    sink.send_with_fallback(&captured, &modified)
        .expect("fallback send");

    let state = mock();
    let attempts = sends(&state.events);
    assert_eq!(attempts.len(), 2, "failed attempt plus original");
    assert_eq!(attempts[0].bytes.as_slice(), modified.bytes());
    assert_eq!(attempts[1].bytes.as_slice(), original.as_slice());
    assert_eq!(source.stats().sent, 1);
    assert!(source.is_open(), "one failure must not trip the watchdog");
}

#[test]
fn checksum_flags_describe_the_sent_bytes() {
    let _serial = reset();
    let broken = tcp_packet(443, b"payload");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((broken.clone(), capture_address(5, 0)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let mut captured = source.recv().expect("recv").expect("packet");
    std::sync::Arc::make_mut(&mut captured.bytes)[40] ^= 0xff; // модифицированный пакет пересчитывает флаги чексумм
    let mut sink = source.sink();
    sink.send(&captured).expect("send");

    let state = mock();
    let attempts = sends(&state.events);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].bytes, *captured.bytes);
    assert!(attempts[0].outbound);
    assert!(!attempts[0].impostor);
    assert!(attempts[0].ip_checksum);
    assert!(
        !attempts[0].tcp_checksum,
        "a corrupted TCP checksum must not be reported as valid"
    );
}

#[test]
fn passthrough_preserves_capture_checksum_flags_without_recomputing() {
    let _serial = reset();
    let pkt = tcp_packet(443, b"quic-or-udp-payload");
    {
        let mut state = mock();
        state.plan.recv_queue.push_back((
            pkt.clone(),
            capture_address(
                9,
                binding::address_flag::IP_CHECKSUM | binding::address_flag::UDP_CHECKSUM,
            ),
        ));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");
    let mut sink = source.sink();
    sink.send(&captured).expect("send");

    let state = mock();
    let attempts = sends(&state.events);
    assert_eq!(attempts.len(), 1);
    assert!(attempts[0].ip_checksum);
    assert!(!attempts[0].tcp_checksum);
    assert!(attempts[0].udp_checksum);
}

#[test]
fn a_badsum_fake_is_sent_with_the_checksum_directive_and_unchanged_bytes() {
    let _serial = reset();
    let mut broken = tcp_packet(443, b"payload");
    // Byte 40 is the first payload byte of a 20-byte IPv4 + 20-byte TCP packet:
    // flipping it leaves both header checksums untouched but makes the stored
    // TCP checksum wrong.
    broken[40] ^= 0xff;
    let fake = PacketRecord::new(
        broken.clone(),
        PacketAddr::outbound()
            .with_impostor(true)
            .with_preserve_tcp_checksum(true),
    );

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let mut sink = source.sink();
    sink.send(&fake).expect("send");

    let state = mock();
    let attempts = sends(&state.events);
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        attempts[0].bytes, broken,
        "the adapter must not rewrite the corrupted decoy bytes"
    );
    assert!(attempts[0].outbound);
    assert!(attempts[0].impostor);
    assert!(attempts[0].ip_checksum);
    assert!(
        attempts[0].tcp_checksum,
        "the directive must keep the corrupted checksum from being recalculated"
    );
}

#[test]
fn send_parts_keeps_the_checksum_directive_for_a_badsum_fake() {
    let _serial = reset();
    let mut broken = tcp_packet(443, b"payload");
    // Byte 40 is the first payload byte of a 20-byte IPv4 + 20-byte TCP packet:
    // flipping it leaves both header checksums untouched but makes the stored
    // TCP checksum wrong.
    broken[40] ^= 0xff;
    let fake = PacketRecord::new(
        broken.clone(),
        PacketAddr::outbound()
            .with_impostor(true)
            .with_preserve_tcp_checksum(true),
    );

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let mut sink = source.sink();
    sink.send_parts(fake.bytes(), &fake.addr)
        .expect("send_parts");

    let state = mock();
    let attempts = sends(&state.events);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].bytes, broken);
    assert!(attempts[0].outbound);
    assert!(attempts[0].impostor);
    assert!(attempts[0].ip_checksum);
    assert!(
        attempts[0].tcp_checksum,
        "the borrowed path must keep the same checksum directive as send"
    );
}

#[test]
fn open_failure_is_reported_without_close() {
    let _serial = reset();
    mock().plan.open_fails = true;

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("open must fail");
    assert_eq!(
        error,
        DivertError::Open {
            code: DEFAULT_FAIL_CODE
        }
    );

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
    assert_eq!(
        error,
        DivertError::Param {
            param: binding::param::VERSION_MAJOR,
            code: DEFAULT_FAIL_CODE,
        }
    );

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
    assert_eq!(
        error,
        DivertError::Param {
            param: binding::param::QUEUE_LENGTH,
            code: DEFAULT_FAIL_CODE,
        }
    );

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
        assert_eq!(
            source.recv(),
            Err(DivertError::Recv {
                code: DEFAULT_FAIL_CODE
            })
        );
        assert!(source.is_open(), "transient errors keep the handle");
    }
    assert_eq!(
        source.recv(),
        Err(DivertError::Recv {
            code: DEFAULT_FAIL_CODE
        })
    );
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

/// Индекс первого события, удовлетворяющего предикату.
fn position(events: &[Event], matches: impl Fn(&Event) -> bool) -> usize {
    events
        .iter()
        .position(matches)
        .expect("the event must be logged")
}

#[test]
fn queue_length_from_config_is_clamped_before_set_param() {
    for (requested, expected) in [
        (1u32, 32u64),
        (31, 32),
        (32, 32),
        (4_096, 4_096),
        (16_384, 16_384),
        (16_385, 16_384),
        (65_536, 16_384),
    ] {
        let _serial = reset();
        let mut config = ServiceConfig::default();
        config.queue.capacity = requested;

        let source = WindowsPacketSource::open(mock_binding(), &config).unwrap_or_else(|error| {
            panic!("capacity {requested} must be clamped and accepted, got {error}")
        });
        assert!(source.is_open());

        let passed = {
            let state = mock();
            state
                .events
                .iter()
                .filter_map(|event| match event {
                    Event::SetParam { param, value } if *param == binding::param::QUEUE_LENGTH => {
                        Some(*value)
                    }
                    _ => None,
                })
                .collect::<Vec<u64>>()
        };
        assert_eq!(
            passed,
            vec![expected],
            "capacity {requested} must reach SetParam as {expected}"
        );
        source.close();
    }
}

#[test]
fn effective_queue_length_is_clamped_to_the_driver_range() {
    assert_eq!(
        effective_queue_length(0),
        binding::param_range::QUEUE_LENGTH_MIN
    );
    assert_eq!(effective_queue_length(31), 32);
    assert_eq!(effective_queue_length(32), 32);
    assert_eq!(effective_queue_length(16_384), 16_384);
    assert_eq!(effective_queue_length(16_385), 16_384);
    assert_eq!(effective_queue_length(65_536), 16_384);
}

#[test]
fn open_failure_carries_access_denied_before_cleanup() {
    let _serial = reset();
    {
        let mut state = mock();
        state.plan.open_fails = true;
        state.plan.fail_code = 5;
    }

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("open must fail");
    assert_eq!(error, DivertError::Open { code: 5 });
    assert!(
        error.to_string().contains("access denied"),
        "the operator needs the reason, got: {error}"
    );

    let state = mock();
    let failed = position(&state.events, |event| matches!(event, Event::Open { .. }));
    assert_eq!(
        state.events.get(failed + 1),
        Some(&Event::GetLastError),
        "GetLastError must be read straight after the failing call"
    );
}

#[test]
fn invalid_image_hash_from_open_is_reported() {
    let _serial = reset();
    {
        let mut state = mock();
        state.plan.open_fails = true;
        state.plan.fail_code = 577;
    }

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("open must fail");
    assert_eq!(error, DivertError::Open { code: 577 });
    assert!(
        error.to_string().contains("invalid image hash"),
        "a bad driver signature must be named, got: {error}"
    );
}

#[test]
fn set_param_failure_keeps_its_code_through_shutdown_and_close() {
    let _serial = reset();
    {
        let mut state = mock();
        state.plan.set_param_fails = true;
        state.plan.fail_code = 5;
    }

    let config = ServiceConfig::default();
    let error = WindowsPacketSource::open(mock_binding(), &config).expect_err("set param");
    assert_eq!(
        error,
        DivertError::Param {
            param: binding::param::QUEUE_LENGTH,
            code: 5,
        }
    );

    let state = mock();
    let failed = position(&state.events, |event| {
        matches!(
            event,
            Event::SetParam { param, .. } if *param == binding::param::QUEUE_LENGTH
        )
    });
    assert_eq!(
        state.events.get(failed + 1),
        Some(&Event::GetLastError),
        "the code must be read before shutdown/close overwrite it"
    );
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Close))
            .count(),
        1,
        "the failed handle is still released exactly once"
    );
}

#[test]
fn missing_driver_service_is_reported_for_recv() {
    let _serial = reset();
    {
        let mut state = mock();
        state.plan.fail_recv_forever = true;
        state.plan.fail_code = 1060;
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let error = source.recv().expect_err("recv must fail");
    assert_eq!(error, DivertError::Recv { code: 1060 });
    assert!(
        error.to_string().contains("service does not exist"),
        "a missing driver service must be named, got: {error}"
    );

    let state = mock();
    let failed = position(&state.events, |event| matches!(event, Event::Recv));
    assert_eq!(
        state.events.get(failed + 1),
        Some(&Event::GetLastError),
        "GetLastError must be read straight after the failing recv"
    );
}

#[test]
fn send_failure_carries_the_win32_code() {
    let _serial = reset();
    let packet = tcp_packet(443, b"denied");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((packet.clone(), capture_address(81, 0)));
        state.plan.send_failures = 1;
        state.plan.fail_code = 5;
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");
    let mut sink = source.sink();
    let error = sink.send(&captured).expect_err("send must fail");
    assert_eq!(error, DivertError::Send { code: 5 });
    assert!(
        error.to_string().contains("access denied"),
        "the operator needs the reason, got: {error}"
    );

    let state = mock();
    let failed = position(&state.events, |event| matches!(event, Event::Send(_)));
    assert_eq!(
        state.events.get(failed + 1),
        Some(&Event::GetLastError),
        "GetLastError must be read straight after the failing send"
    );
}

#[test]
fn adapter_stats_expose_close_diagnostics_for_metrics() {
    let stats = AdapterStats::default();
    assert_eq!(stats.close_timeouts(), 0);
    assert_eq!(stats.shutdown_failures(), 0);
    assert_eq!(stats.lost_after_close(), 0);
    assert_eq!(
        stats.adapter_metrics(),
        [
            (LOST_PACKET_METRIC, 0),
            (CLOSE_TIMEOUT_METRIC, 0),
            (SHUTDOWN_FAILURE_METRIC, 0),
        ],
        "names are fixed for the metric sink"
    );
    assert_eq!(LOST_PACKET_METRIC, "adapter.lost_packets");
    assert_eq!(CLOSE_TIMEOUT_METRIC, "adapter.close_timeouts");
    assert_eq!(SHUTDOWN_FAILURE_METRIC, "adapter.shutdown_failures");
}

#[test]
fn errors_before_the_driver_call_have_a_stable_message() {
    assert_eq!(
        DivertError::Send {
            code: NO_WIN32_CODE,
        }
        .to_string(),
        "WinDivertSend failed: the failure happened before the WinDivert call"
    );
    assert_eq!(
        DivertError::Recv {
            code: NO_WIN32_CODE,
        }
        .to_string(),
        "WinDivertRecv failed: the failure happened before the WinDivert call"
    );
    assert_eq!(
        DivertError::Param {
            param: binding::param::QUEUE_LENGTH,
            code: NO_WIN32_CODE,
        }
        .to_string(),
        "WinDivert parameter 0 failed: the failure happened before the WinDivert call"
    );

    // Настоящий код Win32 по-прежнему читается вместе с причиной.
    assert_eq!(
        DivertError::Send { code: 5 }.to_string(),
        "WinDivertSend failed: Win32 error 5 \
         (access denied: the driver requires administrator rights)"
    );
}

#[test]
fn win32_reason_names_the_documented_codes() {
    for (code, expected) in [
        (5, "access denied"),
        (577, "invalid image hash"),
        (1060, "service does not exist"),
    ] {
        let reason = win32_reason(code).unwrap_or_else(|| panic!("code {code} must be described"));
        assert!(reason.contains(expected), "code {code}: {reason}");
    }
    assert_eq!(
        win32_reason(0),
        None,
        "zero is not a WinDivert failure code"
    );
}

#[test]
fn generated_filter_reaches_the_driver_as_a_nul_terminated_c_string() {
    let _serial = reset();
    let config = ServiceConfig::default();
    let filter = build_filter(&config);
    let c_string = filter_cstring(&filter).expect("the generated filter contains no interior NUL");

    assert_eq!(c_string.as_bytes(), filter.as_bytes());
    assert_eq!(c_string.as_bytes_with_nul().last(), Some(&0));

    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let passed = {
        let state = mock();
        state.events.iter().find_map(|event| match event {
            Event::Open { filter, .. } => Some(filter.clone()),
            _ => None,
        })
    };
    assert_eq!(
        passed.as_deref(),
        Some(c_string.to_str().expect("the generated filter is ASCII")),
        "the driver receives exactly the CString bytes"
    );
    source.close();
}

#[test]
fn interior_nul_filter_is_rejected_before_the_driver_call() {
    let _serial = reset();
    let error = filter_cstring("tcp.DstPort == 80\0 and tcp.Syn").expect_err("interior NUL");
    assert_eq!(error, DivertError::FilterNul);
    assert!(
        mock().events.is_empty(),
        "a rejected filter must not reach the driver"
    );
}

#[test]
fn impostor_fake_does_not_forget_the_pending_original() {
    let _serial = reset();
    let original = tcp_packet(443, b"real-client-hello");
    let fake = tcp_packet(443, b"fake-client-hello");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((original.clone(), capture_address(31, 0)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");

    // Fake TLS: тот же адрес захвата, но impostor-метка и другие байты.
    let fake_record = PacketRecord::new(fake.clone(), captured.addr.with_impostor(true));
    let mut sink = source.sink();
    sink.send(&fake_record).expect("fake send");

    {
        let mut state = mock();
        state.plan.send_failures = 2;
    }
    assert!(matches!(
        sink.send(&captured),
        Err(DivertError::Send { .. })
    ));
    assert!(matches!(
        sink.send(&captured),
        Err(DivertError::Send { .. })
    ));
    assert_eq!(
        source.stats().sent,
        1,
        "only the impostor packet left the host"
    );

    source.close();

    let stats = source.stats();
    assert_eq!(
        stats.reinjected_on_close, 1,
        "the original capture must survive the fake and its failed sends"
    );

    let state = mock();
    let sent = sends(&state.events);
    assert_eq!(
        sent.len(),
        4,
        "fake, two failed originals and one reinjection on close"
    );
    assert_eq!(sent[0].bytes, fake);
    assert_eq!(
        sent[3].bytes, original,
        "close brings the original back once"
    );
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Close))
            .count(),
        1
    );
}

/// A borrowed fake send must leave the capture in the pending queue so close
/// re-injects it once. This does not pin the `forget_pending` skip itself: the
/// impostor flag already prevents the fake from matching the capture.
#[test]
fn a_borrowed_fake_send_keeps_the_pending_original() {
    let _serial = reset();
    let original = tcp_packet(443, b"real-client-hello");
    let fake = tcp_packet(443, b"fake-client-hello");
    {
        let mut state = mock();
        state
            .plan
            .recv_queue
            .push_back((original.clone(), capture_address(31, 0)));
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");
    let mut sink = source.sink();
    sink.send_parts(&fake, &captured.addr.with_impostor(true))
        .expect("borrowed fake send");

    source.close();
    assert_eq!(
        source.stats().reinjected_on_close,
        1,
        "the borrowed fake path must not forget the original capture"
    );
    let state = mock();
    let sent = sends(&state.events);
    assert_eq!(sent.len(), 2, "fake then one reinjection");
    assert_eq!(sent[0].bytes, fake);
    assert_eq!(sent[1].bytes, original);
}

#[test]
fn alternating_recv_ok_send_error() {
    let _serial = reset();
    mock().plan.fail_send_forever = true;
    let mut source = WindowsPacketSource::open(mock_binding(), &ServiceConfig::default()).unwrap();
    let mut sink = source.sink();

    for attempt in 1..=DEFAULT_FAILURE_LIMIT {
        mock().plan.recv_queue.push_back((
            tcp_packet(443, b"fail"),
            capture_address(i64::from(attempt), 0),
        ));
        let packet = source.recv().unwrap().unwrap();
        assert!(matches!(sink.send(&packet), Err(DivertError::Send { .. })));
        assert_eq!(source.is_open(), attempt < DEFAULT_FAILURE_LIMIT);
    }

    assert_eq!(source.stats().captured, u64::from(DEFAULT_FAILURE_LIMIT));
    // Close also tries to reinject each undelivered original once.
    assert_eq!(
        sends(&mock().events).len(),
        2 * DEFAULT_FAILURE_LIMIT as usize
    );
    assert_single_shutdown_and_close(&mut source);
}

fn assert_single_shutdown_and_close(source: &mut WindowsPacketSource) {
    assert!(!source.is_open());
    assert_eq!(source.recv(), Ok(None));
    source.close();
    let state = mock();
    let cleanup: Vec<_> = state
        .events
        .iter()
        .filter(|event| matches!(event, Event::Shutdown(_) | Event::Close))
        .collect();
    assert_eq!(
        cleanup,
        [&Event::Shutdown(binding::shutdown::RECV), &Event::Close]
    );
}

#[test]
fn overflow_send_errors_survive_successful_receives() {
    let _serial = reset();
    let mut config = ServiceConfig::default();
    config.queue.capacity = 1;
    let mut source = WindowsPacketSource::open(mock_binding(), &config).unwrap();
    {
        let mut state = mock();
        state.plan.fail_send_forever = true;
        for index in 0..=DEFAULT_FAILURE_LIMIT {
            state.plan.recv_queue.push_back((
                tcp_packet(443, b"overflow"),
                capture_address(i64::from(index), 0),
            ));
        }
    }
    let _held = source.recv().unwrap().unwrap();
    assert_eq!(source.recv(), Ok(None));
    let count = u64::from(DEFAULT_FAILURE_LIMIT) + 1;
    assert_eq!(source.stats().captured, count);
    assert_eq!(source.stats().lost_after_close, count);
    assert_eq!(sends(&mock().events).len(), count as usize);
    assert_single_shutdown_and_close(&mut source);
}

#[test]
fn watchdog_counts_fallback_once_and_resets_on_original_success() {
    let _serial = reset();
    let mut source = WindowsPacketSource::open(mock_binding(), &ServiceConfig::default()).unwrap();
    let mut sink = source.sink();
    let original = PacketRecord::new(
        tcp_packet(443, b"original"),
        adpi_model::PacketAddr::outbound(),
    );
    let mut modified = original.clone();
    modified.bytes_mut()[40] ^= 0xff;

    mock().plan.send_failures = 2 * (DEFAULT_FAILURE_LIMIT - 1) + 1;
    for _ in 1..DEFAULT_FAILURE_LIMIT {
        assert!(matches!(
            sink.send_with_fallback(&original, &modified),
            Err(DivertError::Send { .. })
        ));
        assert!(source.is_open());
    }
    sink.send_with_fallback(&original, &modified)
        .expect("original accepted");
    assert!(source.is_open());
    assert_eq!(source.stats().sent, 1);
    assert_eq!(
        source.stats().errors,
        u64::from(2 * DEFAULT_FAILURE_LIMIT - 1)
    );
    mock().plan.fail_send_forever = true;
    for attempt in 1..=DEFAULT_FAILURE_LIMIT {
        assert!(matches!(
            sink.send_with_fallback(&original, &modified),
            Err(DivertError::Send { .. })
        ));
        assert_eq!(source.is_open(), attempt < DEFAULT_FAILURE_LIMIT);
    }
    assert_eq!(
        sends(&mock().events).len(),
        4 * DEFAULT_FAILURE_LIMIT as usize
    );
    assert_single_shutdown_and_close(&mut source);
}

#[test]
fn recv_success_resets_the_recv_failure_streak() {
    let _serial = reset();
    let mut source = WindowsPacketSource::open(mock_binding(), &ServiceConfig::default()).unwrap();
    mock().plan.recv_failures = DEFAULT_FAILURE_LIMIT - 1;
    mock()
        .plan
        .recv_queue
        .push_back((tcp_packet(443, b"reset"), capture_address(1, 0)));
    for _ in 1..DEFAULT_FAILURE_LIMIT {
        assert!(matches!(source.recv(), Err(DivertError::Recv { .. })));
    }
    let packet = source.recv().unwrap().unwrap();
    mock().plan.fail_recv_forever = true;
    for attempt in 1..=DEFAULT_FAILURE_LIMIT {
        assert!(matches!(source.recv(), Err(DivertError::Recv { .. })));
        assert_eq!(source.is_open(), attempt < DEFAULT_FAILURE_LIMIT);
    }
    assert_single_shutdown_and_close(&mut source);
    let attempts = sends(&mock().events);
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].bytes, packet.bytes());
}

#[test]
fn successful_send_does_not_reset_recv_errors() {
    let _serial = reset();
    let mut source = WindowsPacketSource::open(mock_binding(), &ServiceConfig::default()).unwrap();
    let mut sink = source.sink();
    let packet = PacketRecord::new(tcp_packet(443, b"send"), adpi_model::PacketAddr::outbound());
    mock().plan.fail_recv_forever = true;
    for attempt in 1..=DEFAULT_FAILURE_LIMIT {
        sink.send(&packet).unwrap();
        assert!(matches!(source.recv(), Err(DivertError::Recv { .. })));
        assert_eq!(source.is_open(), attempt < DEFAULT_FAILURE_LIMIT);
    }
    assert_eq!(source.stats().errors, u64::from(DEFAULT_FAILURE_LIMIT));
    assert_single_shutdown_and_close(&mut source);
}

#[test]
fn watchdog_send_failures_close_the_handle_once() {
    let _serial = reset();
    mock().plan.fail_send_forever = true;

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let mut sink = source.sink();
    let packet = PacketRecord::new(tcp_packet(443, b"fail"), adpi_model::PacketAddr::outbound());

    for _ in 0..DEFAULT_FAILURE_LIMIT - 1 {
        assert!(matches!(sink.send(&packet), Err(DivertError::Send { .. })));
        assert!(
            source.is_open(),
            "single failures must not close the handle"
        );
    }
    assert!(matches!(sink.send(&packet), Err(DivertError::Send { .. })));
    assert!(
        !source.is_open(),
        "the watchdog closes the handle from the send path"
    );

    let stats = source.stats();
    assert_eq!(stats.errors, u64::from(DEFAULT_FAILURE_LIMIT));
    assert_eq!(stats.sent, 0);

    let (closes, shutdowns, sent_before) = {
        let state = mock();
        (
            state
                .events
                .iter()
                .filter(|event| matches!(event, Event::Close))
                .count(),
            state
                .events
                .iter()
                .filter(|event| matches!(event, Event::Shutdown(_)))
                .count(),
            sends(&state.events).len(),
        )
    };
    assert_eq!(closes, 1, "the watchdog close is not repeated");
    assert_eq!(shutdowns, 1, "one wake shutdown precedes the close");
    assert_eq!(sent_before, u64::from(DEFAULT_FAILURE_LIMIT) as usize);

    assert!(matches!(sink.send(&packet), Err(DivertError::Closed)));
    let state = mock();
    assert_eq!(
        sends(&state.events).len(),
        sent_before,
        "a closed sink does not reach the driver"
    );
}

#[test]
fn direct_drain_is_bounded_by_max_direct_drain() {
    let _serial = reset();
    {
        let mut state = mock();
        for index in 0..(MAX_DIRECT_DRAIN + 1) {
            state.plan.recv_queue.push_back((
                tcp_packet(443, &index.to_be_bytes()),
                capture_address(index as i64 + 1, binding::address_flag::IMPOSTOR),
            ));
        }
    }

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    assert_eq!(source.recv(), Err(DivertError::Overloaded));

    let stats = source.stats();
    assert_eq!(stats.captured, MAX_DIRECT_DRAIN as u64);
    assert_eq!(stats.direct, MAX_DIRECT_DRAIN as u64);
    assert_eq!(stats.sent, MAX_DIRECT_DRAIN as u64);
    assert!(
        source.is_open(),
        "a bounded drain must not trip the watchdog"
    );

    let state = mock();
    assert_eq!(sends(&state.events).len(), MAX_DIRECT_DRAIN);
}

#[test]
fn send_address_carries_the_full_capture_metadata() {
    let _serial = reset();
    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let mut sink = source.sink();

    let bytes = tcp_packet(443, b"meta");
    let addr = adpi_model::PacketAddr::outbound()
        .with_loopback(true)
        .with_impostor(true)
        .with_if_idx(9)
        .with_sub_if_idx(3)
        .with_timestamp(77);
    sink.send(&PacketRecord::new(bytes.clone(), addr))
        .expect("send");

    let state = mock();
    let sent = state
        .events
        .iter()
        .find_map(|event| match event {
            Event::Send(packet) => Some(packet.clone()),
            _ => None,
        })
        .expect("send event");

    assert_eq!(sent.bytes, bytes);
    assert_eq!(sent.timestamp, 77);
    assert_eq!(sent.layer, binding::layer::NETWORK);
    assert_eq!(sent.event, binding::event::NETWORK_PACKET);
    assert!(!sent.sniffed);
    assert!(sent.outbound);
    assert!(sent.loopback);
    assert!(sent.impostor);
    assert!(!sent.ipv6, "the MVP never claims IPv6");
    assert!(sent.ip_checksum);
    assert!(sent.tcp_checksum);
    assert!(
        !sent.udp_checksum,
        "the adapter never claims a UDP checksum: UDP is never transformed"
    );
    assert_eq!(sent.if_idx, 9);
    assert_eq!(sent.sub_if_idx, 3);
    assert_eq!(sent.reserved2, 0);
}

#[test]
fn close_survives_a_failed_shutdown_and_counts_it() {
    let _serial = reset();
    mock().plan.shutdown_fails = true;

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    source.close();

    let stats = source.stats();
    assert_eq!(
        stats.shutdown_failures(),
        1,
        "a failed WinDivertShutdown must be diagnosed, not ignored"
    );
    assert_eq!(
        stats.adapter_metrics(),
        [
            (LOST_PACKET_METRIC, 0),
            (CLOSE_TIMEOUT_METRIC, 0),
            (SHUTDOWN_FAILURE_METRIC, 1),
        ],
        "Task 13 reads the close diagnostics from named counters"
    );
    assert!(!source.is_open());

    let state = mock();
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Close))
            .count(),
        1,
        "the handle is still released exactly once"
    );
}
