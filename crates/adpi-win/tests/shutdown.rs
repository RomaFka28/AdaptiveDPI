//! Тесты остановки адаптера: reinject очереди, shutdown и идемпотентный close.
//!
//! Драйвер не загружается: таблица функций собрана из mock'ов. `unsafe`
//! разрешён только потому, что mock пишет через C-указатели так же, как
//! WinDivert; каждый блок помечен SAFETY-комментарием.

#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use adpi_config::ServiceConfig;
use adpi_core::{PacketSink, PacketSource};
use adpi_model::PacketRecord;
use adpi_packet::{fix_ipv4_checksum, fix_tcp_checksum};
use adpi_win::binding::{self, Address, AddressBody, Bool, DataNetwork, Handle, Layer, Param};
use adpi_win::divert::{
    CloseOutcome, DivertError, WinDivertBinding, WindowsPacketSource, CLOSE_WAIT_TIMEOUT,
};
use adpi_win::watchdog::DEFAULT_FAILURE_LIMIT;

const MOCK_HANDLE: usize = 0x1000;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Recv,
    Send { bytes: Vec<u8>, timestamp: i64 },
    Shutdown(i32),
    Close,
}

struct Mock {
    events: Vec<Event>,
    queue: VecDeque<(Vec<u8>, Address)>,
}

static MOCK: Mutex<Mock> = Mutex::new(Mock {
    events: Vec::new(),
    queue: VecDeque::new(),
});

static SERIAL: Mutex<()> = Mutex::new(());

fn mock() -> MutexGuard<'static, Mock> {
    MOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn reset() -> MutexGuard<'static, ()> {
    let serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut state = mock();
    state.events.clear();
    state.queue.clear();
    serial
}

extern "C" fn mock_open(
    _filter: *const c_char,
    _layer: Layer,
    _priority: i16,
    _flags: u64,
) -> Handle {
    MOCK_HANDLE as Handle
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
    let Some((bytes, address)) = state.queue.pop_front() else {
        return binding::FALSE;
    };
    if bytes.len() > packet_len as usize {
        return binding::FALSE;
    }
    // SAFETY: адаптер передал буфер длиной не меньше bytes.len() и валидные
    // out-указатели recv_len и addr, живущие до конца вызова.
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
        timestamp: address.timestamp,
    });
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

extern "C" fn mock_set_param(_handle: Handle, _param: Param, _value: u64) -> Bool {
    binding::TRUE
}

extern "C" fn mock_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let version = match param {
        binding::param::VERSION_MAJOR => 2,
        binding::param::VERSION_MINOR => 2,
        _ => return binding::FALSE,
    };
    // SAFETY: адаптер передал валидный out-указатель value.
    unsafe {
        *value = version;
    }
    binding::TRUE
}

/// `GetLastError`-заглушка: в этих тестах ни один сбой не проверяется.
extern "system" fn no_win32_error() -> u32 {
    0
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
        no_win32_error,
    )
}

fn tcp_packet(dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let mut bytes = vec![0u8; total_len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 6;
    bytes[12..16].copy_from_slice(&[192, 168, 0, 2]);
    bytes[16..20].copy_from_slice(&[93, 184, 216, 34]);
    bytes[20..22].copy_from_slice(&50_000u16.to_be_bytes());
    bytes[22..24].copy_from_slice(&dst_port.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = 0x18;
    bytes[34..36].copy_from_slice(&65_535u16.to_be_bytes());
    bytes[40..].copy_from_slice(payload);
    fix_ipv4_checksum(&mut bytes).expect("IPv4 checksum");
    fix_tcp_checksum(&mut bytes).expect("TCP checksum");
    bytes
}

fn capture_address(timestamp: i64) -> Address {
    Address {
        timestamp,
        flags: binding::address_flag::OUTBOUND,
        reserved2: 0,
        body: AddressBody {
            network: DataNetwork {
                if_idx: 7,
                sub_if_idx: 0,
            },
        },
    }
}

fn enqueue(packet: &[u8], timestamp: i64) {
    mock()
        .queue
        .push_back((packet.to_vec(), capture_address(timestamp)));
}

fn sends(events: &[Event]) -> Vec<Event> {
    events
        .iter()
        .filter(|event| matches!(event, Event::Send { .. }))
        .cloned()
        .collect()
}

#[test]
fn pending_packets_are_reinjected_before_shutdown_and_close() {
    let _serial = reset();
    let first = tcp_packet(443, b"first");
    let second = tcp_packet(80, b"second");
    enqueue(&first, 21);
    enqueue(&second, 22);

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let held_first = source.recv().expect("recv").expect("first");
    let held_second = source.recv().expect("recv").expect("second");
    assert_eq!(held_first.bytes(), first.as_slice());
    assert_eq!(held_second.bytes(), second.as_slice());

    source.close();

    let stats = source.stats();
    assert_eq!(stats.reinjected_on_close, 2);

    let state = mock();
    let order: Vec<Event> = state
        .events
        .iter()
        .filter(|event| {
            matches!(
                event,
                Event::Send { .. } | Event::Shutdown(_) | Event::Close
            )
        })
        .cloned()
        .collect();
    assert_eq!(
        order,
        vec![
            Event::Send {
                bytes: first,
                timestamp: 21,
            },
            Event::Send {
                bytes: second,
                timestamp: 22,
            },
            Event::Shutdown(binding::shutdown::RECV),
            Event::Close,
        ],
        "queue is returned before the handle is shut down and closed"
    );
}

#[test]
fn sent_packet_is_not_reinjected_twice() {
    let _serial = reset();
    let packet = tcp_packet(443, b"payload");
    enqueue(&packet, 31);

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");

    let mut sink = source.sink();
    sink.send(&captured).expect("send");
    source.close();

    let stats = source.stats();
    assert_eq!(stats.sent, 1);
    assert_eq!(stats.reinjected_on_close, 0);

    let state = mock();
    assert_eq!(
        sends(&state.events).len(),
        1,
        "exactly one send of the packet"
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

#[test]
fn repeated_close_reinjects_once() {
    let _serial = reset();
    let packet = tcp_packet(443, b"once");
    enqueue(&packet, 41);

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let _held = source.recv().expect("recv").expect("packet");

    source.close();
    source.close();
    source.close();

    let stats = source.stats();
    assert_eq!(stats.reinjected_on_close, 1);

    let state = mock();
    assert_eq!(sends(&state.events).len(), 1);
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Shutdown(_)))
            .count(),
        1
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

#[test]
fn close_without_pending_does_not_send() {
    let _serial = reset();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    source.close();

    let state = mock();
    assert!(sends(&state.events).is_empty());
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Shutdown(_)))
            .count(),
        1
    );
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Close))
            .count(),
        1
    );
    assert!(!source.is_open());
}

#[test]
fn send_after_close_is_rejected_without_touching_the_driver() {
    let _serial = reset();
    let packet = tcp_packet(443, b"payload");
    enqueue(&packet, 51);

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let captured = source.recv().expect("recv").expect("packet");
    let mut sink = source.sink();

    source.close();
    let before = sends(&mock().events).len();
    assert_eq!(sink.send(&captured), Err(DivertError::Closed));

    let state = mock();
    assert_eq!(sends(&state.events).len(), before);
}

#[test]
fn recv_after_close_reports_shutdown() {
    let _serial = reset();

    let config = ServiceConfig::default();
    let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    source.close();

    assert!(source.recv().expect("recv after close").is_none());

    let state = mock();
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| matches!(event, Event::Recv))
            .count(),
        0,
        "a closed source never calls WinDivertRecv"
    );
}

#[test]
fn drop_closes_the_handle_once() {
    let _serial = reset();
    let packet = tcp_packet(443, b"drop");
    enqueue(&packet, 61);

    let config = ServiceConfig::default();
    {
        let mut source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
        let _held = source.recv().expect("recv").expect("packet");
    }

    let state = mock();
    assert_eq!(
        sends(&state.events).len(),
        1,
        "Drop reinjects the pending packet"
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

#[test]
fn synthetic_packet_without_timestamp_still_sends() {
    let _serial = reset();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");
    let mut sink = source.sink();

    let fake = PacketRecord::new(tcp_packet(443, b"fake"), adpi_model::PacketAddr::outbound());
    sink.send(&fake).expect("synthetic send");
    assert_eq!(source.stats().sent, 1);
}

// ---------------------------------------------------------------------------
// Блокирующий mock: WinDivertRecv ждёт WinDivertShutdown, как настоящий драйвер.
// ---------------------------------------------------------------------------

/// Значение handle для блокирующего mock'а.
const GATE_HANDLE: usize = 0x2000;

/// Состояние блокирующего mock'а.
struct Gate {
    /// Сколько раз драйвер вошёл в блокирующий recv.
    recv_entered: u32,
    /// Сколько раз вызывался WinDivertShutdown.
    shutdown_called: u32,
    /// Сколько раз вызывался WinDivertClose.
    close_called: u32,
}

impl Gate {
    const fn new() -> Self {
        Self {
            recv_entered: 0,
            shutdown_called: 0,
            close_called: 0,
        }
    }
}

static GATE: Mutex<Gate> = Mutex::new(Gate::new());
static GATE_CV: Condvar = Condvar::new();

fn gate() -> MutexGuard<'static, Gate> {
    GATE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

extern "C" fn gate_open(
    _filter: *const c_char,
    _layer: Layer,
    _priority: i16,
    _flags: u64,
) -> Handle {
    GATE_HANDLE as Handle
}

extern "C" fn gate_recv(
    _handle: Handle,
    _packet: *mut c_void,
    _packet_len: u32,
    _recv_len: *mut u32,
    _addr: *mut Address,
) -> Bool {
    let mut state = gate();
    state.recv_entered += 1;
    GATE_CV.notify_all();

    // Как настоящий WinDivertRecv: вызов не возвращается, пока другой поток не
    // вызовет WinDivertShutdown. Мьютекс состояния отпускается на время сна.
    while state.shutdown_called == 0 {
        state = GATE_CV
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    drop(state);

    binding::FALSE
}

extern "C" fn gate_send(
    _handle: Handle,
    _packet: *const c_void,
    _packet_len: u32,
    _send_len: *mut u32,
    _addr: *const Address,
) -> Bool {
    binding::TRUE
}

extern "C" fn gate_shutdown(_handle: Handle, _how: i32) -> Bool {
    let mut state = gate();
    state.shutdown_called += 1;
    GATE_CV.notify_all();
    binding::TRUE
}

extern "C" fn gate_close(_handle: Handle) -> Bool {
    gate().close_called += 1;
    binding::TRUE
}

extern "C" fn gate_set_param(_handle: Handle, _param: Param, _value: u64) -> Bool {
    binding::TRUE
}

extern "C" fn gate_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let version = match param {
        binding::param::VERSION_MAJOR => 2,
        binding::param::VERSION_MINOR => 2,
        _ => return binding::FALSE,
    };
    // SAFETY: адаптер передал валидный out-указатель value.
    unsafe {
        *value = version;
    }
    binding::TRUE
}

fn gate_binding() -> WinDivertBinding {
    WinDivertBinding::new(
        gate_open,
        gate_recv,
        gate_send,
        gate_shutdown,
        gate_close,
        gate_set_param,
        gate_get_param,
        no_win32_error,
    )
}

/// Ждёт, пока рабочий поток войдёт в блокирующий recv.
fn wait_for_blocked_recv() {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut state = gate();
    while state.recv_entered == 0 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "recv never entered the blocking driver call"
        );
        state = GATE_CV
            .wait_timeout(state, remaining)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
    }
}

#[test]
fn close_from_another_thread_wakes_a_blocked_recv() {
    let _serial = reset();
    *gate() = Gate::new();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(gate_binding(), &config).expect("open");
    let sink = source.sink();

    let worker = std::thread::spawn(move || {
        let mut source = source;
        let result = source.recv();
        (source.is_open(), result)
    });

    wait_for_blocked_recv();

    // close из другого потока обязан разбудить recv через WinDivertShutdown,
    // а не ждать мьютекс, который держит сам заблокированный вызов.
    let started = Instant::now();
    sink.close();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "close must not wait for the blocked recv call"
    );

    let (open_after_close, result) = worker.join().expect("recv thread must finish");
    assert!(
        result.expect("recv result").is_none(),
        "a closed source returns no packet"
    );
    assert!(!open_after_close, "handle is closed after close()");

    let state = gate();
    assert_eq!(state.recv_entered, 1, "one blocking recv call");
    assert_eq!(
        state.shutdown_called, 1,
        "the wake shutdown is issued exactly once"
    );
    assert_eq!(state.close_called, 1, "the handle closes exactly once");
}

// ---------------------------------------------------------------------------
// Barrier mock: recv is still inside FFI when close starts, and it returns a
// real packet only after the test releases it. This pins the ordering
// recv returns -> packet queued -> reinjected -> shutdown -> close.
// ---------------------------------------------------------------------------

/// Значение handle для barrier-mock'а.
const BARRIER_HANDLE: usize = 0x3000;

/// Состояние barrier-mock'а.
struct Barrier {
    /// Сколько раз драйвер вошёл в recv.
    recv_entered: u32,
    /// Сколько раз вызывался WinDivertShutdown.
    shutdown_called: u32,
    /// Тест разрешил recv вернуться.
    release_recv: bool,
    /// Сколько раз recv вернулся в адаптер.
    recv_returned: u32,
    /// Сколько раз вызывался WinDivertClose.
    close_called: u32,
    /// Сколько раз вызывался WinDivertSend.
    send_called: u32,
    /// Close случился раньше возврата recv.
    close_before_recv_return: bool,
    /// Close случился раньше переинжекции позднего пакета.
    close_before_send: bool,
    /// Байты переинжектированных пакетов.
    sent: Vec<Vec<u8>>,
}

impl Barrier {
    const fn new() -> Self {
        Self {
            recv_entered: 0,
            shutdown_called: 0,
            release_recv: false,
            recv_returned: 0,
            close_called: 0,
            send_called: 0,
            close_before_recv_return: false,
            close_before_send: false,
            sent: Vec::new(),
        }
    }
}

static BARRIER: Mutex<Barrier> = Mutex::new(Barrier::new());
static BARRIER_CV: Condvar = Condvar::new();

/// Пакет, который barrier-mock отдаст после пробуждения от shutdown.
static BARRIER_PACKET: Mutex<Option<(Vec<u8>, Address)>> = Mutex::new(None);

fn barrier() -> MutexGuard<'static, Barrier> {
    BARRIER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Ждёт выполнения предиката на состоянии barrier-mock'а.
fn barrier_wait_until(mut ready: impl FnMut(&Barrier) -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut state = barrier();
    while !ready(&state) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "{what} did not happen in time");
        state = BARRIER_CV
            .wait_timeout(state, remaining)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
    }
}

extern "C" fn barrier_open(
    _filter: *const c_char,
    _layer: Layer,
    _priority: i16,
    _flags: u64,
) -> Handle {
    BARRIER_HANDLE as Handle
}

extern "C" fn barrier_recv(
    _handle: Handle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut Address,
) -> Bool {
    let mut state = barrier();
    state.recv_entered += 1;
    BARRIER_CV.notify_all();

    // Настоящий WinDivertRecv не возвращается, пока не придёт пакет или
    // WinDivertShutdown. Здесь пакет уже «пришёл», но тест держит вызов внутри
    // FFI, чтобы close успел начаться до возврата.
    while state.shutdown_called == 0 {
        state = BARRIER_CV
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    while !state.release_recv {
        state = BARRIER_CV
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    state.recv_returned += 1;
    BARRIER_CV.notify_all();
    drop(state);

    let payload = BARRIER_PACKET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let Some((bytes, address)) = payload else {
        return binding::FALSE;
    };
    if bytes.len() > packet_len as usize {
        return binding::FALSE;
    }
    // SAFETY: адаптер передал буфер длиной не меньше bytes.len() и валидные
    // out-указатели recv_len и addr, живущие до конца вызова.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), packet.cast::<u8>(), bytes.len());
        *recv_len = bytes.len() as u32;
        *addr = address;
    }
    binding::TRUE
}

extern "C" fn barrier_send(
    _handle: Handle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    _addr: *const Address,
) -> Bool {
    // SAFETY: адаптер передал буфер ровно на packet_len байт.
    let bytes =
        unsafe { std::slice::from_raw_parts(packet.cast::<u8>(), packet_len as usize) }.to_vec();
    let mut state = barrier();
    state.send_called += 1;
    if state.close_called > 0 {
        state.close_before_send = true;
    }
    state.sent.push(bytes);
    // SAFETY: адаптер передал валидный out-указатель send_len.
    unsafe {
        *send_len = packet_len;
    }
    binding::TRUE
}

extern "C" fn barrier_shutdown(_handle: Handle, _how: i32) -> Bool {
    let mut state = barrier();
    state.shutdown_called += 1;
    BARRIER_CV.notify_all();
    binding::TRUE
}

extern "C" fn barrier_close(_handle: Handle) -> Bool {
    let mut state = barrier();
    state.close_called += 1;
    if state.recv_returned == 0 {
        state.close_before_recv_return = true;
    }
    if state.send_called == 0 {
        state.close_before_send = true;
    }
    BARRIER_CV.notify_all();
    binding::TRUE
}

extern "C" fn barrier_set_param(_handle: Handle, _param: Param, _value: u64) -> Bool {
    binding::TRUE
}

extern "C" fn barrier_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let version = match param {
        binding::param::VERSION_MAJOR => 2,
        binding::param::VERSION_MINOR => 2,
        _ => return binding::FALSE,
    };
    // SAFETY: адаптер передал валидный out-указатель value.
    unsafe {
        *value = version;
    }
    binding::TRUE
}

fn barrier_binding() -> WinDivertBinding {
    WinDivertBinding::new(
        barrier_open,
        barrier_recv,
        barrier_send,
        barrier_shutdown,
        barrier_close,
        barrier_set_param,
        barrier_get_param,
        no_win32_error,
    )
}

#[test]
fn close_waits_for_recv_and_reinjects_the_packet_it_returned() {
    let _serial = reset();
    let packet = tcp_packet(443, b"late");
    *barrier() = Barrier::new();
    *BARRIER_PACKET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) =
        Some((packet.clone(), capture_address(71)));

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(barrier_binding(), &config).expect("open");
    let stats_sink = source.sink();
    let first_sink = source.sink();
    let second_sink = source.sink();

    let worker = std::thread::spawn(move || {
        let mut source = source;
        let result = source.recv();
        (source.is_open(), result)
    });

    barrier_wait_until(|state| state.recv_entered == 1, "recv entering the driver");

    let first = std::thread::spawn(move || first_sink.close());
    barrier_wait_until(
        |state| state.shutdown_called == 1,
        "the first close waking recv",
    );

    // recv всё ещё внутри FFI: close не имеет права ни закрывать handle, ни
    // переинжектировать очередь, пока пакет не вернулся и не лёг в pending.
    {
        let state = barrier();
        assert_eq!(
            state.close_called, 0,
            "WinDivertClose ran before the in-flight recv returned"
        );
        assert_eq!(
            state.send_called, 0,
            "reinjection ran before the in-flight recv returned its packet"
        );
    }

    let entered = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let entered_second = Arc::clone(&entered);
    let done_second = Arc::clone(&done);
    let second = std::thread::spawn(move || {
        entered_second.store(true, Ordering::SeqCst);
        second_sink.close();
        done_second.store(true, Ordering::SeqCst);
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    while !entered.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the second close never started");
        std::thread::yield_now();
    }
    let second_returned_early = {
        let deadline = Instant::now() + Duration::from_millis(300);
        while !done.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        done.load(Ordering::SeqCst)
    };
    assert!(
        !second_returned_early,
        "a second close must wait for the first close to finish"
    );

    {
        let mut state = barrier();
        state.release_recv = true;
        BARRIER_CV.notify_all();
    }

    let (open_after_close, result) = worker.join().expect("recv thread must finish");
    first.join().expect("first close thread must finish");
    second.join().expect("second close thread must finish");

    assert!(
        result.expect("recv result").is_none(),
        "a closing source returns no packet to the pipeline"
    );
    assert!(!open_after_close, "handle is closed after close()");

    let state = barrier();
    assert_eq!(state.recv_entered, 1, "one blocking recv call");
    assert_eq!(state.recv_returned, 1, "recv returned exactly once");
    assert_eq!(
        state.shutdown_called, 1,
        "the wake shutdown is issued exactly once"
    );
    assert_eq!(state.close_called, 1, "the handle closes exactly once");
    assert_eq!(state.send_called, 1, "the late packet is sent exactly once");
    assert!(
        !state.close_before_recv_return,
        "WinDivertClose ran before recv returned: handle closed under FFI"
    );
    assert!(
        !state.close_before_send,
        "handle closed before the packet returned by recv was reinjected"
    );
    assert_eq!(
        state.sent,
        vec![packet.clone()],
        "the packet returned during close is reinjected unchanged"
    );

    let stats = stats_sink.stats();
    assert_eq!(stats.captured, 1);
    assert_eq!(stats.direct, 0);
    assert_eq!(
        stats.reinjected_on_close, 1,
        "the packet returned during close is accounted as reinjected, not dropped"
    );
}

// ---------------------------------------------------------------------------
// Watchdog mock: recv stays inside the driver until the test releases it and
// send always fails, so the watchdog trips from the send path while a recv is
// still in flight.
// ---------------------------------------------------------------------------

/// Значение handle для watchdog-mock'а.
const WATCHDOG_HANDLE: usize = 0x4000;

/// Состояние watchdog-mock'а.
struct WatchdogState {
    /// Сколько раз драйвер вошёл в recv.
    recv_entered: u32,
    /// Сколько раз вызывался WinDivertShutdown.
    shutdown_called: u32,
    /// Тест разрешил recv вернуться.
    release_recv: bool,
    /// Сколько раз recv вернулся в адаптер.
    recv_returned: u32,
    /// Сколько раз вызывался WinDivertClose.
    close_called: u32,
    /// Сколько раз вызывался WinDivertSend.
    send_called: u32,
    /// Close случился раньше возврата recv.
    close_before_recv_return: bool,
}

impl WatchdogState {
    const fn new() -> Self {
        Self {
            recv_entered: 0,
            shutdown_called: 0,
            release_recv: false,
            recv_returned: 0,
            close_called: 0,
            send_called: 0,
            close_before_recv_return: false,
        }
    }
}

static WATCHDOG: Mutex<WatchdogState> = Mutex::new(WatchdogState::new());
static WATCHDOG_CV: Condvar = Condvar::new();

fn watchdog_state() -> MutexGuard<'static, WatchdogState> {
    WATCHDOG
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Ждёт выполнения предиката на состоянии watchdog-mock'а.
fn watchdog_wait_until(mut ready: impl FnMut(&WatchdogState) -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut state = watchdog_state();
    while !ready(&state) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "{what} did not happen in time");
        state = WATCHDOG_CV
            .wait_timeout(state, remaining)
            .unwrap_or_else(|poison| poison.into_inner())
            .0;
    }
}

extern "C" fn watchdog_open(
    _filter: *const c_char,
    _layer: Layer,
    _priority: i16,
    _flags: u64,
) -> Handle {
    WATCHDOG_HANDLE as Handle
}

extern "C" fn watchdog_recv(
    _handle: Handle,
    _packet: *mut c_void,
    _packet_len: u32,
    _recv_len: *mut u32,
    _addr: *mut Address,
) -> Bool {
    let mut state = watchdog_state();
    state.recv_entered += 1;
    WATCHDOG_CV.notify_all();

    while state.shutdown_called == 0 {
        state = WATCHDOG_CV
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    // Пока тест не отпустит вызов, драйвер «всё ещё внутри» recv: именно в
    // этом окне close обязан ждать, а не закрывать handle.
    while !state.release_recv {
        state = WATCHDOG_CV
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    state.recv_returned += 1;
    WATCHDOG_CV.notify_all();
    binding::FALSE
}

extern "C" fn watchdog_send(
    _handle: Handle,
    _packet: *const c_void,
    _packet_len: u32,
    _send_len: *mut u32,
    _addr: *const Address,
) -> Bool {
    watchdog_state().send_called += 1;
    binding::FALSE
}

extern "C" fn watchdog_shutdown(_handle: Handle, _how: i32) -> Bool {
    let mut state = watchdog_state();
    state.shutdown_called += 1;
    WATCHDOG_CV.notify_all();
    binding::TRUE
}

extern "C" fn watchdog_close(_handle: Handle) -> Bool {
    let mut state = watchdog_state();
    state.close_called += 1;
    if state.recv_returned == 0 {
        state.close_before_recv_return = true;
    }
    WATCHDOG_CV.notify_all();
    binding::TRUE
}

extern "C" fn watchdog_set_param(_handle: Handle, _param: Param, _value: u64) -> Bool {
    binding::TRUE
}

extern "C" fn watchdog_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let version = match param {
        binding::param::VERSION_MAJOR => 2,
        binding::param::VERSION_MINOR => 2,
        _ => return binding::FALSE,
    };
    // SAFETY: адаптер передал валидный out-указатель value.
    unsafe {
        *value = version;
    }
    binding::TRUE
}

fn watchdog_binding() -> WinDivertBinding {
    WinDivertBinding::new(
        watchdog_open,
        watchdog_recv,
        watchdog_send,
        watchdog_shutdown,
        watchdog_close,
        watchdog_set_param,
        watchdog_get_param,
        no_win32_error,
    )
}

#[test]
fn watchdog_close_from_send_waits_for_the_in_flight_recv() {
    let _serial = reset();
    *watchdog_state() = WatchdogState::new();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(watchdog_binding(), &config).expect("open");
    let sink = source.sink();
    let packet = PacketRecord::new(tcp_packet(443, b"fake"), adpi_model::PacketAddr::outbound());

    let recv_thread = std::thread::spawn(move || {
        let mut source = source;
        let result = source.recv();
        (source.is_open(), result)
    });
    watchdog_wait_until(|state| state.recv_entered == 1, "recv entering the driver");

    let send_thread = std::thread::spawn(move || {
        let mut sink = sink;
        let mut last = Ok(());
        for _ in 0..DEFAULT_FAILURE_LIMIT {
            last = PacketSink::send(&mut sink, &packet);
        }
        last
    });

    // Сторож сработал: shutdown уже вызван, но close обязан ждать возврата
    // recv из FFI.
    watchdog_wait_until(|state| state.shutdown_called == 1, "the watchdog shutdown");
    {
        let state = watchdog_state();
        assert_eq!(
            state.close_called, 0,
            "WinDivertClose ran while recv was still inside the driver"
        );
        assert_eq!(state.recv_returned, 0);
    }

    {
        let mut state = watchdog_state();
        state.release_recv = true;
        WATCHDOG_CV.notify_all();
    }

    let last = send_thread.join().expect("send thread must finish");
    assert!(
        matches!(last, Err(DivertError::Send { .. })),
        "the failing send still reports its own error"
    );

    let (open_after_close, result) = recv_thread.join().expect("recv thread must finish");
    assert!(
        result.expect("recv result").is_none(),
        "a closing source returns no packet"
    );
    assert!(
        !open_after_close,
        "the handle is closed after the watchdog close"
    );

    let state = watchdog_state();
    assert_eq!(state.send_called, DEFAULT_FAILURE_LIMIT);
    assert_eq!(state.recv_returned, 1, "recv returned before close");
    assert_eq!(
        state.shutdown_called, 1,
        "the wake shutdown is issued exactly once"
    );
    assert_eq!(state.close_called, 1, "the handle closes exactly once");
    assert!(
        !state.close_before_recv_return,
        "WinDivertClose ran before recv returned: handle closed under FFI"
    );
}

// ---------------------------------------------------------------------------
// Stuck mock: WinDivertShutdown fails and recv never returns, so close has to
// give up at the fail-open budget instead of closing under the FFI call.
// ---------------------------------------------------------------------------

/// Значение handle для stuck-mock'а.
const STUCK_HANDLE: usize = 0x5000;

/// Состояние stuck-mock'а.
struct StuckState {
    /// Сколько раз драйвер вошёл в recv.
    recv_entered: u32,
    /// Сколько раз вызывался WinDivertShutdown.
    shutdown_called: u32,
    /// Сколько раз вызывался WinDivertClose.
    close_called: u32,
}

impl StuckState {
    const fn new() -> Self {
        Self {
            recv_entered: 0,
            shutdown_called: 0,
            close_called: 0,
        }
    }
}

static STUCK: Mutex<StuckState> = Mutex::new(StuckState::new());
static STUCK_CV: Condvar = Condvar::new();

fn stuck_state() -> MutexGuard<'static, StuckState> {
    STUCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Ждёт выполнения предиката на состоянии stuck-mock'а.
fn stuck_wait_until(mut ready: impl FnMut(&StuckState) -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut state = stuck_state();
    while !ready(&state) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "{what} did not happen in time");
        state = STUCK_CV
            .wait_timeout(state, remaining)
            .unwrap_or_else(|poison| poison.into_inner())
            .0;
    }
}

extern "C" fn stuck_open(
    _filter: *const c_char,
    _layer: Layer,
    _priority: i16,
    _flags: u64,
) -> Handle {
    STUCK_HANDLE as Handle
}

extern "C" fn stuck_recv(
    _handle: Handle,
    _packet: *mut c_void,
    _packet_len: u32,
    _recv_len: *mut u32,
    _addr: *mut Address,
) -> Bool {
    let mut state = stuck_state();
    state.recv_entered += 1;
    STUCK_CV.notify_all();

    // Настоящий recv не проснулся: shutdown в этом моке вернул FALSE. Вызов
    // остаётся внутри драйвера до конца процесса.
    loop {
        state = STUCK_CV
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}

extern "C" fn stuck_send(
    _handle: Handle,
    _packet: *const c_void,
    _packet_len: u32,
    _send_len: *mut u32,
    _addr: *const Address,
) -> Bool {
    binding::TRUE
}

extern "C" fn stuck_shutdown(_handle: Handle, _how: i32) -> Bool {
    let mut state = stuck_state();
    state.shutdown_called += 1;
    STUCK_CV.notify_all();
    binding::FALSE
}

extern "C" fn stuck_close(_handle: Handle) -> Bool {
    let mut state = stuck_state();
    state.close_called += 1;
    STUCK_CV.notify_all();
    binding::TRUE
}

extern "C" fn stuck_set_param(_handle: Handle, _param: Param, _value: u64) -> Bool {
    binding::TRUE
}

extern "C" fn stuck_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let version = match param {
        binding::param::VERSION_MAJOR => 2,
        binding::param::VERSION_MINOR => 2,
        _ => return binding::FALSE,
    };
    // SAFETY: адаптер передал валидный out-указатель value.
    unsafe {
        *value = version;
    }
    binding::TRUE
}

fn stuck_binding() -> WinDivertBinding {
    WinDivertBinding::new(
        stuck_open,
        stuck_recv,
        stuck_send,
        stuck_shutdown,
        stuck_close,
        stuck_set_param,
        stuck_get_param,
        no_win32_error,
    )
}

#[test]
fn close_gives_up_without_closing_under_a_stuck_recv() {
    let _serial = reset();
    *stuck_state() = StuckState::new();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(stuck_binding(), &config).expect("open");
    let sink = source.sink();

    // Поток намеренно остаётся заблокированным в stuck_recv: shutdown не
    // сработал, и разбудить его нечем. Имя видно в дампе; поток завершится
    // вместе с процессом, поэтому runtime теста ограничен бюджетом close.
    let stuck_recv_thread = std::thread::Builder::new()
        .name("stuck-recv".to_owned())
        .spawn(move || {
            let mut source = source;
            let _ = source.recv();
        })
        .expect("spawn stuck recv");
    stuck_wait_until(|state| state.recv_entered == 1, "recv entering the driver");

    let started = Instant::now();
    let outcome = sink.try_close();
    let elapsed = started.elapsed();
    assert_eq!(outcome, CloseOutcome::Failed, "the close gives up");
    assert!(sink.close_failed(), "the failure is exposed");
    assert!(
        sink.close_failed_sticky(),
        "the sticky flag must record the failure too"
    );
    assert!(
        elapsed >= CLOSE_WAIT_TIMEOUT,
        "close must wait for the fail-open budget, returned in {elapsed:?}"
    );
    assert!(
        elapsed < CLOSE_WAIT_TIMEOUT * 4,
        "close must not hang on a stuck recv, returned in {elapsed:?}"
    );

    let stats = sink.stats();
    assert_eq!(stats.close_timeouts(), 1, "the timeout is diagnosed");
    assert_eq!(
        stats.shutdown_failures(),
        1,
        "the failed shutdown is diagnosed"
    );
    assert!(!sink.is_open(), "a failed close stops the adapter");

    let repeated = Instant::now();
    assert_eq!(sink.try_close(), CloseOutcome::Failed);
    assert!(
        repeated.elapsed() < CLOSE_WAIT_TIMEOUT,
        "a repeated close must not wait for the barrier again"
    );

    {
        let state = stuck_state();
        assert_eq!(state.shutdown_called, 1);
        assert_eq!(
            state.close_called, 0,
            "WinDivertClose must never run under a recv still inside the driver"
        );
    }

    drop(stuck_recv_thread);
}

// ---------------------------------------------------------------------------
// Late mock: WinDivertShutdown fails and recv blocks until the test releases it,
// then returns a queued packet. Used to prove that a close which gave up is
// finished once the FFI call is no longer in flight.
// ---------------------------------------------------------------------------

/// Значение handle для late-mock'а.
const LATE_HANDLE: usize = 0x6000;

/// Состояние late-mock'а.
struct LateState {
    /// Сколько раз драйвер вошёл в recv.
    recv_entered: u32,
    /// Сколько раз вызывался WinDivertShutdown.
    shutdown_called: u32,
    /// Сколько раз вызывался WinDivertClose.
    close_called: u32,
    /// recv блокируется, пока тест не выставит release.
    block: bool,
    /// Тест разрешил блокированному recv вернуться.
    release: bool,
    /// Пакеты, которые вернёт разблокированный recv.
    queue: VecDeque<(Vec<u8>, Address)>,
}

impl LateState {
    const fn new() -> Self {
        Self {
            recv_entered: 0,
            shutdown_called: 0,
            close_called: 0,
            block: false,
            release: false,
            queue: VecDeque::new(),
        }
    }
}

static LATE: Mutex<LateState> = Mutex::new(LateState::new());
static LATE_CV: Condvar = Condvar::new();

fn late_state() -> MutexGuard<'static, LateState> {
    LATE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Ждёт выполнения предиката на состоянии late-mock'а.
fn late_wait_until(mut ready: impl FnMut(&LateState) -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut state = late_state();
    while !ready(&state) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "{what} did not happen in time");
        state = LATE_CV
            .wait_timeout(state, remaining)
            .unwrap_or_else(|poison| poison.into_inner())
            .0;
    }
}

extern "C" fn late_open(
    _filter: *const c_char,
    _layer: Layer,
    _priority: i16,
    _flags: u64,
) -> Handle {
    LATE_HANDLE as Handle
}

extern "C" fn late_recv(
    _handle: Handle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut Address,
) -> Bool {
    let mut state = late_state();
    state.recv_entered += 1;
    LATE_CV.notify_all();

    // shutdown в этом моке возвращает FALSE, поэтому разбудить вызов может
    // только тест: пока release не выставлен, драйвер «внутри» recv.
    while state.block && !state.release {
        state = LATE_CV
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    let Some((bytes, address)) = state.queue.pop_front() else {
        return binding::FALSE;
    };
    if bytes.len() > packet_len as usize {
        return binding::FALSE;
    }
    // SAFETY: адаптер передал буфер длиной не меньше bytes.len() и валидные
    // out-указатели recv_len и addr, живущие до конца вызова.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), packet.cast::<u8>(), bytes.len());
        *recv_len = bytes.len() as u32;
        *addr = address;
    }
    binding::TRUE
}

extern "C" fn late_send(
    _handle: Handle,
    _packet: *const c_void,
    _packet_len: u32,
    _send_len: *mut u32,
    _addr: *const Address,
) -> Bool {
    binding::TRUE
}

extern "C" fn late_shutdown(_handle: Handle, _how: i32) -> Bool {
    let mut state = late_state();
    state.shutdown_called += 1;
    LATE_CV.notify_all();
    binding::FALSE
}

extern "C" fn late_close(_handle: Handle) -> Bool {
    let mut state = late_state();
    state.close_called += 1;
    LATE_CV.notify_all();
    binding::TRUE
}

extern "C" fn late_set_param(_handle: Handle, _param: Param, _value: u64) -> Bool {
    binding::TRUE
}

extern "C" fn late_get_param(_handle: Handle, param: Param, value: *mut u64) -> Bool {
    let version = match param {
        binding::param::VERSION_MAJOR => 2,
        binding::param::VERSION_MINOR => 2,
        _ => return binding::FALSE,
    };
    // SAFETY: адаптер передал валидный out-указатель value.
    unsafe {
        *value = version;
    }
    binding::TRUE
}

fn late_binding() -> WinDivertBinding {
    WinDivertBinding::new(
        late_open,
        late_recv,
        late_send,
        late_shutdown,
        late_close,
        late_set_param,
        late_get_param,
        no_win32_error,
    )
}

#[test]
fn recv_returning_after_the_close_timeout_finishes_the_close() {
    let _serial = reset();
    *late_state() = LateState::new();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(late_binding(), &config).expect("open");
    let sink = source.sink();

    let held = tcp_packet(443, b"held");
    {
        let mut state = late_state();
        state.queue.push_back((held.clone(), capture_address(101)));
    }
    let mut receiver = source;
    let first = receiver.recv().expect("recv").expect("held packet");
    assert_eq!(first.bytes(), held.as_slice());

    {
        let mut state = late_state();
        state.block = true;
    }
    let recv_thread = std::thread::Builder::new()
        .name("late-recv".to_owned())
        .spawn(move || {
            let result = receiver.recv();
            (receiver.is_open(), result)
        })
        .expect("spawn late recv");
    late_wait_until(
        |state| state.recv_entered == 2,
        "the second recv entering the driver",
    );

    // Закрытие сдаётся: recv не вышел из FFI. Ожидающий пакет вернуть уже
    // нечем, поэтому он учитывается как потерянный.
    assert_eq!(sink.try_close(), CloseOutcome::Failed);
    assert!(sink.close_failed());
    let stats = sink.stats();
    assert_eq!(stats.close_timeouts(), 1);
    assert_eq!(
        stats.lost_after_close(),
        1,
        "the packet held at the timeout is accounted as lost"
    );
    assert_eq!(stats.reinjected_on_close, 0);

    // recv возвращает пакет уже после сдачи close: FFI больше не в работе,
    // поэтому закрытие довершается, а поздний пакет возвращается в сеть.
    let late = tcp_packet(443, b"late");
    {
        let mut state = late_state();
        state.queue.push_back((late.clone(), capture_address(102)));
        state.release = true;
        LATE_CV.notify_all();
    }

    let (open_after, result) = recv_thread.join().expect("recv thread must finish");
    assert!(
        result.expect("recv result").is_none(),
        "a failed close returns no packet to the pipeline"
    );
    assert!(!open_after, "the completion closes the handle");

    let stats = sink.stats();
    assert_eq!(stats.close_timeouts(), 1, "the timeout is reported once");
    assert_eq!(
        stats.reinjected_on_close, 1,
        "the packet returned after the timeout is sent, not dropped"
    );
    assert_eq!(
        stats.lost_after_close(),
        1,
        "only the packet abandoned at the timeout is lost"
    );
    assert!(!sink.is_open());
    assert!(
        !sink.close_failed(),
        "the transient flag is cleared after the deferred close completes"
    );
    assert!(
        sink.close_failed_sticky(),
        "the sticky flag must survive the completed close"
    );
    assert_eq!(
        sink.try_close(),
        CloseOutcome::AlreadyClosed,
        "a later close reports AlreadyClosed, which must not hide the sticky failure"
    );
    assert!(sink.close_failed_sticky());
    assert!(
        !sink.close_failed(),
        "close no longer reports failure after the completion"
    );

    let state = late_state();
    assert_eq!(
        state.close_called, 1,
        "the handle is closed exactly once, after recv returned"
    );
}

#[test]
fn try_close_reports_closed_then_already_closed() {
    let _serial = reset();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(mock_binding(), &config).expect("open");

    assert_eq!(source.try_close(), CloseOutcome::Closed);
    assert_eq!(source.try_close(), CloseOutcome::AlreadyClosed);
    assert!(!source.close_failed());
    assert!(!source.is_open());

    let sink = source.sink();
    assert_eq!(sink.try_close(), CloseOutcome::AlreadyClosed);
    assert!(CloseOutcome::Closed.is_closed());
    assert!(CloseOutcome::AlreadyClosed.is_closed());
    assert!(CloseOutcome::Failed.is_failed());
}

#[test]
fn recv_failing_after_the_close_timeout_completes_without_a_driver_error() {
    let _serial = reset();
    *late_state() = LateState::new();

    let config = ServiceConfig::default();
    let source = WindowsPacketSource::open(late_binding(), &config).expect("open");
    let sink = source.sink();

    {
        let mut state = late_state();
        state.block = true;
    }
    let recv_thread = std::thread::Builder::new()
        .name("late-recv-false".to_owned())
        .spawn(move || {
            let mut source = source;
            let result = source.recv();
            (source.is_open(), result)
        })
        .expect("spawn late recv");
    late_wait_until(|state| state.recv_entered == 1, "recv entering the driver");

    assert_eq!(sink.try_close(), CloseOutcome::Failed);

    // recv возвращает FALSE уже после отказа close: это штатное завершение
    // закрытия, а не ошибка драйвера.
    {
        let mut state = late_state();
        state.release = true;
        LATE_CV.notify_all();
    }

    let (open_after, result) = recv_thread.join().expect("recv thread must finish");
    assert!(result
        .expect("a shutdown-like FALSE is not a driver error")
        .is_none());
    assert!(!open_after);

    let stats = sink.stats();
    assert_eq!(stats.errors, 0, "the FALSE is a shutdown, not a failure");
    assert_eq!(stats.close_timeouts(), 1);
    assert_eq!(late_state().close_called, 1, "the close is completed");
}
