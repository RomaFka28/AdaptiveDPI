//! ABI declarations for the WinDivert 2.2.2 user-mode API.
//!
//! The declarations below mirror `include/windivert.h` at tag `v2.2.2`
//! (<https://github.com/basil00/WinDivert/blob/v2.2.2/include/windivert.h>).
//! Only the ANSI API is bound: the filter string is `const char *` and the
//! library exports no wide-character variant.
//!
//! # What this module deliberately does not do
//!
//! * It does not carry `#[link(name = "WinDivert")]`. Declaring a foreign item
//!   is a compile-time ABI statement only: no import library is consulted and
//!   no `WinDivert.dll` is opened by this crate or by its tests, so test
//!   binaries link and run without any vendor binary. Run-time resolution of
//!   these exports does not exist yet: a production loader based on
//!   `LoadLibraryW`/`GetProcAddress` is still missing, and GNU link
//!   validation, dynamic loading and the live driver window are Task 14 (see
//!   `docs/adr/0001-windivert-binding.md`).
//! * It does not translate errors. A failing WinDivert call sets the calling
//!   thread's Win32 last-error slot and returns `FALSE`; `GetLastError` from
//!   `kernel32` reads that slot. The declaration lives here so the adapter can
//!   carry its address in the function table and read the code immediately
//!   after the failure, before another Win32 call on the same thread replaces
//!   it.
//! * It does not open a handle, install or start the driver, or call any
//!   WinDivert function. The `extern` block is a signature catalogue; the
//!   function-pointer aliases are the entry point for the production loader
//!   that Task 14 still has to add.
//!
//! # Unsafe invariants the caller must uphold
//!
//! * Every `*const c_char` filter is a NUL-terminated ANSI string that outlives
//!   the call (use `std::ffi::CString`).
//! * A `Handle` returned by `WinDivertOpen` is valid until its owner closes it
//!   exactly once. Null and `usize::MAX as Handle` (`INVALID_HANDLE_VALUE`) mean
//!   failure. Closing a stale handle is not undefined behaviour inside
//!   WinDivert (it returns `FALSE` with `ERROR_INVALID_HANDLE`), but the value
//!   may have been reused by the kernel, so a late close can hit an unrelated
//!   resource. Close through RAII (`Drop`) or an idempotent wrapper that takes
//!   the handle by value and clears it after the first close.
//! * Packet pointers are valid for the stated length, and `*_len` out-pointers
//!   are writable. Buffers passed to `WinDivertSend*` are only read.
//! * `GetLastError` must be read immediately after a `FALSE` return, before any
//!   other Windows call can overwrite it.
//! * Packet bytes are in network byte order. Checksum flags decide the
//!   responsibility: a set `IPChecksum`/`TCPChecksum`/`UDPChecksum`
//!   promises that the checksum bytes are already correct and WinDivert leaves
//!   them untouched; a cleared flag makes the driver recalculate that checksum
//!   on send (internally through its helper). The adapter itself never calls
//!   `WinDivertHelperCalcChecksums`, so a strategy that changes bytes and
//!   keeps a flag set must fix that checksum itself.
//! * A handle is not shared between threads without external synchronisation in
//!   the adapter.
//! * An `Overlapped` passed to `WinDivertRecvEx`/`WinDivertSendEx` stays pinned
//!   in place and alive until that I/O completes. The kernel writes
//!   `Internal`/`InternalHigh` and reads `h_event` asynchronously, so keep the
//!   value in a `Box`/`Pin` and never copy or move it; `Overlapped` is
//!   deliberately not `Copy`/`Clone`.

#![allow(non_snake_case)] // Foreign item names must match the C exports exactly.
#![allow(clippy::too_many_arguments)] // `WinDivertRecvEx`/`SendEx` take eight C arguments.

use core::ffi::{c_char, c_void};

/// Windows `BOOL`: a 32-bit signed integer, not Rust `bool`.
pub type Bool = i32;

/// Windows `TRUE`.
pub const TRUE: Bool = 1;

/// Windows `FALSE`.
pub const FALSE: Bool = 0;

/// Opaque WinDivert handle (`HANDLE`).
///
/// A successful open returns a real handle; failure returns null or
/// `INVALID_HANDLE_VALUE` (`usize::MAX as Handle`).
pub type Handle = *mut c_void;

/// WinDivert layer selector (`WINDIVERT_LAYER`, a C `enum`, hence `int`).
pub type Layer = i32;

/// WinDivert handle parameter (`WINDIVERT_PARAM`, a C `enum`, hence `int`).
pub type Param = i32;

/// WinDivert shutdown selector (`WINDIVERT_SHUTDOWN`, a C `enum`, hence `int`).
pub type Shutdown = i32;

/// `WINDIVERT_LAYER_*` values.
pub mod layer {
    use super::Layer;

    /// `WINDIVERT_LAYER_NETWORK`: the normal network layer.
    pub const NETWORK: Layer = 0;
    /// `WINDIVERT_LAYER_NETWORK_FORWARD`: forwarded packets.
    pub const NETWORK_FORWARD: Layer = 1;
    /// `WINDIVERT_LAYER_FLOW`: flow events.
    pub const FLOW: Layer = 2;
    /// `WINDIVERT_LAYER_SOCKET`: socket events.
    pub const SOCKET: Layer = 3;
    /// `WINDIVERT_LAYER_REFLECT`: handle lifecycle events.
    pub const REFLECT: Layer = 4;
}

/// `WINDIVERT_EVENT_*` values carried in `Address::event`.
pub mod event {
    /// `WINDIVERT_EVENT_NETWORK_PACKET`.
    pub const NETWORK_PACKET: i32 = 0;
    /// `WINDIVERT_EVENT_FLOW_ESTABLISHED`.
    pub const FLOW_ESTABLISHED: i32 = 1;
    /// `WINDIVERT_EVENT_FLOW_DELETED`.
    pub const FLOW_DELETED: i32 = 2;
    /// `WINDIVERT_EVENT_SOCKET_BIND`.
    pub const SOCKET_BIND: i32 = 3;
    /// `WINDIVERT_EVENT_SOCKET_CONNECT`.
    pub const SOCKET_CONNECT: i32 = 4;
    /// `WINDIVERT_EVENT_SOCKET_LISTEN`.
    pub const SOCKET_LISTEN: i32 = 5;
    /// `WINDIVERT_EVENT_SOCKET_ACCEPT`.
    pub const SOCKET_ACCEPT: i32 = 6;
    /// `WINDIVERT_EVENT_SOCKET_CLOSE`.
    pub const SOCKET_CLOSE: i32 = 7;
    /// `WINDIVERT_EVENT_REFLECT_OPEN`.
    pub const REFLECT_OPEN: i32 = 8;
    /// `WINDIVERT_EVENT_REFLECT_CLOSE`.
    pub const REFLECT_CLOSE: i32 = 9;
}

/// `WINDIVERT_PARAM_*` values for `WinDivertSetParam`/`WinDivertGetParam`.
pub mod param {
    use super::Param;

    /// `WINDIVERT_PARAM_QUEUE_LENGTH`.
    pub const QUEUE_LENGTH: Param = 0;
    /// `WINDIVERT_PARAM_QUEUE_TIME` (milliseconds).
    pub const QUEUE_TIME: Param = 1;
    /// `WINDIVERT_PARAM_QUEUE_SIZE` (bytes).
    pub const QUEUE_SIZE: Param = 2;
    /// `WINDIVERT_PARAM_VERSION_MAJOR`.
    pub const VERSION_MAJOR: Param = 3;
    /// `WINDIVERT_PARAM_VERSION_MINOR`.
    pub const VERSION_MINOR: Param = 4;
    /// `WINDIVERT_PARAM_MAX`.
    pub const MAX: Param = VERSION_MINOR;
}

/// Accepted range of `WINDIVERT_PARAM_QUEUE_LENGTH` in WinDivert 2.2.2.
///
/// `windivert.h` defines a closed range: `WinDivertSetParam` fails with
/// `ERROR_INVALID_PARAMETER` for a queue length below the minimum or above the
/// maximum. Values are `UINT64` on the API boundary.
pub mod param_range {
    /// `WINDIVERT_PARAM_QUEUE_LENGTH_MIN`.
    pub const QUEUE_LENGTH_MIN: u64 = 32;
    /// `WINDIVERT_PARAM_QUEUE_LENGTH_MAX`.
    pub const QUEUE_LENGTH_MAX: u64 = 16_384;
    /// `WINDIVERT_PARAM_QUEUE_LENGTH_DEFAULT`.
    pub const QUEUE_LENGTH_DEFAULT: u64 = 4_096;
}

/// Win32 error codes that `GetLastError` reports for WinDivert failures.
///
/// The adapter distinguishes these three codes because each one has a different
/// operator action: rights, driver signature, or a driver that is not
/// installed. The numbers come from `winerror.h`.
pub mod win32_error {
    /// `ERROR_ACCESS_DENIED`: WinDivert needs administrator rights.
    pub const ACCESS_DENIED: u32 = 5;
    /// `ERROR_INVALID_IMAGE_HASH`: the driver signature is not trusted.
    pub const INVALID_IMAGE_HASH: u32 = 577;
    /// `ERROR_SERVICE_DOES_NOT_EXIST`: the WinDivert driver is not installed.
    pub const SERVICE_DOES_NOT_EXIST: u32 = 1_060;
}

/// `WINDIVERT_FLAG_*` values for the `flags` argument of `WinDivertOpen`.
pub mod flag {
    /// `WINDIVERT_FLAG_SNIFF`.
    pub const SNIFF: u64 = 0x0001;
    /// `WINDIVERT_FLAG_DROP`.
    pub const DROP: u64 = 0x0002;
    /// `WINDIVERT_FLAG_RECV_ONLY` (also `WINDIVERT_FLAG_READ_ONLY`).
    pub const RECV_ONLY: u64 = 0x0004;
    /// `WINDIVERT_FLAG_SEND_ONLY` (also `WINDIVERT_FLAG_WRITE_ONLY`).
    pub const SEND_ONLY: u64 = 0x0008;
    /// `WINDIVERT_FLAG_NO_INSTALL`.
    pub const NO_INSTALL: u64 = 0x0010;
    /// `WINDIVERT_FLAG_FRAGMENTS`.
    pub const FRAGMENTS: u64 = 0x0020;
}

/// `WINDIVERT_SHUTDOWN_*` values for `WinDivertShutdown`.
pub mod shutdown {
    use super::Shutdown;

    /// `WINDIVERT_SHUTDOWN_RECV`.
    pub const RECV: Shutdown = 0x1;
    /// `WINDIVERT_SHUTDOWN_SEND`.
    pub const SEND: Shutdown = 0x2;
    /// `WINDIVERT_SHUTDOWN_BOTH`.
    pub const BOTH: Shutdown = 0x3;
    /// `WINDIVERT_SHUTDOWN_MAX`.
    pub const MAX: Shutdown = BOTH;
}

// ---------------------------------------------------------------------------
// Structures
// ---------------------------------------------------------------------------

// WINDIVERT_ADDRESS bitfield word: Layer:8 | Event:8 | Sniffed:1 | Outbound:1 |
// Loopback:1 | Impostor:1 | IPv6:1 | IPChecksum:1 | TCPChecksum:1 |
// UDPChecksum:1 | Reserved1:8. MSVC and MinGW allocate bitfields LSB first.
const LAYER_MASK: u32 = 0x0000_00ff;
const EVENT_MASK: u32 = 0x0000_ff00;
const EVENT_SHIFT: u32 = 8;

/// Bits of the `Address::flags` word.
///
/// `Address` reads them through its accessors; the adapter sets them when it
/// builds an address for `WinDivertSend`. The bit positions come from the
/// C bitfields and are LSB-first.
pub mod address_flag {
    /// `Sniffed:1`.
    pub const SNIFFED: u32 = 1 << 16;
    /// `Outbound:1`.
    pub const OUTBOUND: u32 = 1 << 17;
    /// `Loopback:1`.
    pub const LOOPBACK: u32 = 1 << 18;
    /// `Impostor:1`.
    pub const IMPOSTOR: u32 = 1 << 19;
    /// `IPv6:1`.
    pub const IPV6: u32 = 1 << 20;
    /// `IPChecksum:1`.
    pub const IP_CHECKSUM: u32 = 1 << 21;
    /// `TCPChecksum:1`.
    pub const TCP_CHECKSUM: u32 = 1 << 22;
    /// `UDPChecksum:1`.
    pub const UDP_CHECKSUM: u32 = 1 << 23;

    /// Every documented flag bit: the mask `Address::for_send` copies.
    ///
    /// `Reserved1` (bits 24..31), the layer and the event are not part of it.
    pub const SEND_MASK: u32 =
        SNIFFED | OUTBOUND | LOOPBACK | IMPOSTOR | IPV6 | IP_CHECKSUM | TCP_CHECKSUM | UDP_CHECKSUM;
}

/// `WINDIVERT_DATA_NETWORK`: network-layer payload of `Address`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DataNetwork {
    /// Packet's interface index (`IfIdx`).
    pub if_idx: u32,
    /// Packet's sub-interface index (`SubIfIdx`).
    pub sub_if_idx: u32,
}

/// `WINDIVERT_DATA_FLOW`: flow-layer payload (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DataFlow {
    /// Endpoint ID.
    pub endpoint_id: u64,
    /// Parent endpoint ID.
    pub parent_endpoint_id: u64,
    /// Owning process ID.
    pub process_id: u32,
    /// Local address as four 32-bit words (IPv4 or IPv6).
    pub local_addr: [u32; 4],
    /// Remote address as four 32-bit words (IPv4 or IPv6).
    pub remote_addr: [u32; 4],
    /// Local port.
    pub local_port: u16,
    /// Remote port.
    pub remote_port: u16,
    /// IP protocol number.
    pub protocol: u8,
}

/// `WINDIVERT_DATA_SOCKET`: socket-layer payload (64 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DataSocket {
    /// Endpoint ID.
    pub endpoint_id: u64,
    /// Parent endpoint ID.
    pub parent_endpoint_id: u64,
    /// Owning process ID.
    pub process_id: u32,
    /// Local address as four 32-bit words (IPv4 or IPv6).
    pub local_addr: [u32; 4],
    /// Remote address as four 32-bit words (IPv4 or IPv6).
    pub remote_addr: [u32; 4],
    /// Local port.
    pub local_port: u16,
    /// Remote port.
    pub remote_port: u16,
    /// IP protocol number.
    pub protocol: u8,
}

/// `WINDIVERT_DATA_REFLECT`: reflect-layer payload (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DataReflect {
    /// Handle open time.
    pub timestamp: i64,
    /// Owning process ID.
    pub process_id: u32,
    /// Handle layer, widened from the C enum.
    pub layer: Layer,
    /// Handle flags.
    pub flags: u64,
    /// Handle priority.
    pub priority: i16,
}

/// Anonymous union embedded in `Address`; 64 bytes, 8-byte aligned.
///
/// The C header embeds an unnamed union, so the Rust counterpart is a named
/// field whose type is this union.
#[repr(C)]
#[derive(Clone, Copy)]
pub union AddressBody {
    /// Network-layer view.
    pub network: DataNetwork,
    /// Flow-layer view.
    pub flow: DataFlow,
    /// Socket-layer view.
    pub socket: DataSocket,
    /// Reflect-layer view.
    pub reflect: DataReflect,
    /// Raw reserved bytes; the union is always 64 bytes wide.
    pub reserved: [u8; 64],
}

impl Default for AddressBody {
    fn default() -> Self {
        Self { reserved: [0; 64] }
    }
}

/// `WINDIVERT_ADDRESS`: 80 bytes on x64, 8-byte aligned.
///
/// Offsets fixed by the header and locked by `tests/binding_compile.rs`:
/// timestamp 0, bitfield word 8, `Reserved2` 12, union body 16.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Address {
    /// Packet timestamp (`INT64`).
    pub timestamp: i64,
    /// `Layer:8 | Event:8 | Sniffed:1 | Outbound:1 | Loopback:1 | Impostor:1 |
    /// IPv6:1 | IPChecksum:1 | TCPChecksum:1 | UDPChecksum:1 | Reserved1:8`,
    /// packed little-endian in a `UINT32`. Read it through the accessors.
    pub flags: u32,
    /// `Reserved2`: reserved by the header.
    ///
    /// WinDivert documents no meaning for it and does not require an application
    /// to carry the captured value through a re-injection, so the adapter never
    /// reads it and always writes zero. Treat it as opaque padding, not as a
    /// channel for keep-state between `WinDivertRecv` and `WinDivertSend`.
    pub reserved2: u32,
    /// Layer-specific payload.
    pub body: AddressBody,
}

impl Address {
    /// Packet layer (`Layer:8`).
    pub const fn layer(&self) -> Layer {
        (self.flags & LAYER_MASK) as Layer
    }

    /// Packet event (`Event:8`).
    pub const fn event(&self) -> i32 {
        ((self.flags & EVENT_MASK) >> EVENT_SHIFT) as i32
    }

    /// `Sniffed:1`.
    pub const fn sniffed(&self) -> bool {
        self.flags & address_flag::SNIFFED != 0
    }

    /// `Outbound:1`.
    pub const fn outbound(&self) -> bool {
        self.flags & address_flag::OUTBOUND != 0
    }

    /// `Loopback:1`.
    pub const fn loopback(&self) -> bool {
        self.flags & address_flag::LOOPBACK != 0
    }

    /// `Impostor:1`.
    pub const fn impostor(&self) -> bool {
        self.flags & address_flag::IMPOSTOR != 0
    }

    /// `IPv6:1`.
    pub const fn is_ipv6(&self) -> bool {
        self.flags & address_flag::IPV6 != 0
    }

    /// `IPChecksum:1` (IPv4 header checksum was valid).
    pub const fn ip_checksum(&self) -> bool {
        self.flags & address_flag::IP_CHECKSUM != 0
    }

    /// `TCPChecksum:1` (TCP checksum was valid).
    pub const fn tcp_checksum(&self) -> bool {
        self.flags & address_flag::TCP_CHECKSUM != 0
    }

    /// `UDPChecksum:1` (UDP checksum was valid).
    pub const fn udp_checksum(&self) -> bool {
        self.flags & address_flag::UDP_CHECKSUM != 0
    }

    /// Builds a network-layer address for `WinDivertSend`.
    ///
    /// The adapter always sends at `WINDIVERT_LAYER_NETWORK`, so the layer and
    /// the `WINDIVERT_EVENT_NETWORK_PACKET` event are fixed. `flags`
    /// contributes only the `Sniffed`…`UDPChecksum` bits of
    /// [`address_flag::SEND_MASK`]; the layer, the event and `Reserved1` are
    /// replaced, so a caller bit cannot leak into a reserved field. `Reserved2`
    /// stays zero.
    #[must_use]
    pub const fn for_send(timestamp: i64, flags: u32, if_idx: u32, sub_if_idx: u32) -> Self {
        Self {
            timestamp,
            flags: (layer::NETWORK as u32 & LAYER_MASK)
                | (event::NETWORK_PACKET as u32 & 0x00ff) << EVENT_SHIFT
                | (flags & address_flag::SEND_MASK),
            reserved2: 0,
            body: AddressBody {
                network: DataNetwork { if_idx, sub_if_idx },
            },
        }
    }
}

/// Windows `OVERLAPPED`, needed by `WinDivertRecvEx`/`WinDivertSendEx`.
///
/// Only the x64 layout is modelled: 32 bytes, `h_event` at offset 24.
///
/// # Lifetime
///
/// The kernel writes `Internal`/`InternalHigh` and reads `h_event` while an
/// overlapped I/O is pending, so the value must stay pinned at one address and
/// alive until the operation completes. Keep it in a `Box` (or `Pin`) owned by
/// the same state machine that owns the handle.
///
/// `Overlapped` is deliberately **not** `Copy` or `Clone`: duplicating it
/// creates two values that both look like they own the same pending I/O.
#[repr(C)]
#[derive(Debug)]
pub struct Overlapped {
    /// `Internal`: reserved for the I/O manager.
    pub internal: usize,
    /// `InternalHigh`: reserved for the I/O manager.
    pub internal_high: usize,
    /// Low 32 bits of the file offset.
    pub offset: u32,
    /// High 32 bits of the file offset.
    pub offset_high: u32,
    /// Manual-reset event handle, or null.
    pub h_event: Handle,
}

/// `WINDIVERT_IPHDR`: 20 bytes.
///
/// The first byte packs `HdrLength:4` in the low nibble and `Version:4` in the
/// high nibble; use `Ipv4Hdr::version` and `Ipv4Hdr::header_length` instead of
/// decoding it by hand.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ipv4Hdr {
    /// Low nibble: `HdrLength` in 32-bit words; high nibble: `Version`.
    pub version_and_header_length: u8,
    /// Type of service.
    pub tos: u8,
    /// Total length in bytes (network byte order).
    pub length: u16,
    /// Identification.
    pub id: u16,
    /// Fragment offset and flags.
    pub frag_off: u16,
    /// Time to live.
    pub ttl: u8,
    /// Protocol number.
    pub protocol: u8,
    /// Header checksum.
    pub checksum: u16,
    /// Source address (network byte order).
    pub src_addr: u32,
    /// Destination address (network byte order).
    pub dst_addr: u32,
}

impl Ipv4Hdr {
    /// IP version (high nibble).
    pub const fn version(&self) -> u8 {
        self.version_and_header_length >> 4
    }

    /// Header length in 32-bit words (`HdrLength:4`).
    pub const fn header_length(&self) -> u8 {
        self.version_and_header_length & 0x0f
    }

    /// Header length in bytes.
    pub const fn header_length_bytes(&self) -> usize {
        self.header_length() as usize * 4
    }
}

/// `WINDIVERT_IPV6HDR`: 40 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Ipv6Hdr {
    /// Low nibble: `TrafficClass0`; high nibble: `Version` (`0x60` for IPv6).
    pub traffic_class0_and_version: u8,
    /// `FlowLabel0:4 | TrafficClass1:4`.
    pub flow_label0_and_traffic_class1: u8,
    /// `FlowLabel1`: low 16 bits of the 20-bit flow label; `FlowLabel0` holds
    /// bits 19..16.
    pub flow_label1: u16,
    /// Payload length.
    pub length: u16,
    /// Next header (protocol) number.
    pub next_hdr: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Source address as four 32-bit words.
    pub src_addr: [u32; 4],
    /// Destination address as four 32-bit words.
    pub dst_addr: [u32; 4],
}

impl Ipv6Hdr {
    /// IP version (high nibble), expected to be 6.
    pub const fn version(&self) -> u8 {
        self.traffic_class0_and_version >> 4
    }
}

/// `WINDIVERT_TCPHDR`: 20 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpHdr {
    /// Source port (network byte order).
    pub src_port: u16,
    /// Destination port (network byte order).
    pub dst_port: u16,
    /// Sequence number.
    pub seq_num: u32,
    /// Acknowledgement number.
    pub ack_num: u32,
    /// `Reserved1:4 | HdrLength:4 | Fin:1 | Syn:1 | Rst:1 | Psh:1 | Ack:1 |
    /// Urg:1 | Reserved2:2`, packed little-endian in a `UINT16`.
    pub flags: u16,
    /// Receive window.
    pub window: u16,
    /// Checksum.
    pub checksum: u16,
    /// Urgent pointer.
    pub urg_ptr: u16,
}

impl TcpHdr {
    /// Header length in 32-bit words (`HdrLength:4`).
    pub const fn header_length(&self) -> u16 {
        (self.flags >> 4) & 0x000f
    }

    /// Header length in bytes.
    pub const fn header_length_bytes(&self) -> usize {
        self.header_length() as usize * 4
    }

    /// `Fin` flag.
    pub const fn fin(&self) -> bool {
        self.flags & (1 << 8) != 0
    }

    /// `Syn` flag.
    pub const fn syn(&self) -> bool {
        self.flags & (1 << 9) != 0
    }

    /// `Rst` flag.
    pub const fn rst(&self) -> bool {
        self.flags & (1 << 10) != 0
    }

    /// `Psh` flag.
    pub const fn psh(&self) -> bool {
        self.flags & (1 << 11) != 0
    }

    /// `Ack` flag.
    pub const fn ack(&self) -> bool {
        self.flags & (1 << 12) != 0
    }

    /// `Urg` flag.
    pub const fn urg(&self) -> bool {
        self.flags & (1 << 13) != 0
    }
}

/// `WINDIVERT_UDPHDR`: 8 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UdpHdr {
    /// Source port (network byte order).
    pub src_port: u16,
    /// Destination port (network byte order).
    pub dst_port: u16,
    /// Datagram length in bytes, including this header.
    pub length: u16,
    /// Checksum.
    pub checksum: u16,
}

/// `WINDIVERT_HELPER_NO_*` flags for `WinDivertHelperCalcChecksums`.
pub mod helper_flag {
    /// `WINDIVERT_HELPER_NO_IP_CHECKSUM`.
    pub const NO_IP_CHECKSUM: u64 = 1;
    /// `WINDIVERT_HELPER_NO_ICMP_CHECKSUM`.
    pub const NO_ICMP_CHECKSUM: u64 = 2;
    /// `WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM`.
    pub const NO_ICMPV6_CHECKSUM: u64 = 4;
    /// `WINDIVERT_HELPER_NO_TCP_CHECKSUM`.
    pub const NO_TCP_CHECKSUM: u64 = 8;
    /// `WINDIVERT_HELPER_NO_UDP_CHECKSUM`.
    pub const NO_UDP_CHECKSUM: u64 = 16;
}

// ---------------------------------------------------------------------------
// Foreign declarations
// ---------------------------------------------------------------------------

// No `#[link]` attribute on purpose: these declarations never pull in
// WinDivert.lib or WinDivert.dll at link time. Task 14 owns load/link wiring.
extern "C" {
    /// `HANDLE WinDivertOpen(const char *filter, WINDIVERT_LAYER layer, INT16 priority, UINT64 flags)`.
    pub fn WinDivertOpen(filter: *const c_char, layer: Layer, priority: i16, flags: u64) -> Handle;

    /// `BOOL WinDivertRecv(HANDLE, VOID *pPacket, UINT, UINT *pRecvLen, WINDIVERT_ADDRESS *)`.
    pub fn WinDivertRecv(
        handle: Handle,
        packet: *mut c_void,
        packet_len: u32,
        recv_len: *mut u32,
        addr: *mut Address,
    ) -> Bool;

    /// `BOOL WinDivertRecvEx(HANDLE, VOID *, UINT, UINT *, UINT64, WINDIVERT_ADDRESS *, UINT *, LPOVERLAPPED)`.
    pub fn WinDivertRecvEx(
        handle: Handle,
        packet: *mut c_void,
        packet_len: u32,
        recv_len: *mut u32,
        flags: u64,
        addr: *mut Address,
        addr_len: *mut u32,
        overlapped: *mut Overlapped,
    ) -> Bool;

    /// `BOOL WinDivertSend(HANDLE, const VOID *, UINT, UINT *, const WINDIVERT_ADDRESS *)`.
    pub fn WinDivertSend(
        handle: Handle,
        packet: *const c_void,
        packet_len: u32,
        send_len: *mut u32,
        addr: *const Address,
    ) -> Bool;

    /// `BOOL WinDivertSendEx(HANDLE, const VOID *, UINT, UINT *, UINT64, const WINDIVERT_ADDRESS *, UINT, LPOVERLAPPED)`.
    pub fn WinDivertSendEx(
        handle: Handle,
        packet: *const c_void,
        packet_len: u32,
        send_len: *mut u32,
        flags: u64,
        addr: *const Address,
        addr_len: u32,
        overlapped: *mut Overlapped,
    ) -> Bool;

    /// `BOOL WinDivertShutdown(HANDLE, WINDIVERT_SHUTDOWN how)`.
    pub fn WinDivertShutdown(handle: Handle, how: Shutdown) -> Bool;

    /// `BOOL WinDivertClose(HANDLE)`.
    pub fn WinDivertClose(handle: Handle) -> Bool;

    /// `BOOL WinDivertSetParam(HANDLE, WINDIVERT_PARAM, UINT64)`.
    pub fn WinDivertSetParam(handle: Handle, param: Param, value: u64) -> Bool;

    /// `BOOL WinDivertGetParam(HANDLE, WINDIVERT_PARAM, UINT64 *)`.
    pub fn WinDivertGetParam(handle: Handle, param: Param, value: *mut u64) -> Bool;

    /// `BOOL WinDivertHelperCalcChecksums(VOID *, UINT, WINDIVERT_ADDRESS *, UINT64)`.
    pub fn WinDivertHelperCalcChecksums(
        packet: *mut c_void,
        packet_len: u32,
        addr: *mut Address,
        flags: u64,
    ) -> Bool;
}

// `GetLastError` is a `kernel32` function, not a WinDivert export: WinDivert
// sets the calling thread's last-error slot when it returns FALSE, and
// `GetLastError` reads that slot. The declaration is here so the adapter can
// take its address into the function table.
extern "system" {
    /// `DWORD GetLastError(void)` from `kernel32`: the calling thread's
    /// last-error code.
    pub fn GetLastError() -> u32;
}

// ---------------------------------------------------------------------------
// Function pointer types for the deferred dynamic loader
// ---------------------------------------------------------------------------

/// `WinDivertOpen` signature.
pub type WinDivertOpenFn =
    unsafe extern "C" fn(filter: *const c_char, layer: Layer, priority: i16, flags: u64) -> Handle;

/// `WinDivertRecv` signature.
pub type WinDivertRecvFn = unsafe extern "C" fn(
    handle: Handle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut Address,
) -> Bool;

/// `WinDivertRecvEx` signature.
pub type WinDivertRecvExFn = unsafe extern "C" fn(
    handle: Handle,
    packet: *mut c_void,
    packet_len: u32,
    recv_len: *mut u32,
    flags: u64,
    addr: *mut Address,
    addr_len: *mut u32,
    overlapped: *mut Overlapped,
) -> Bool;

/// `WinDivertSend` signature.
pub type WinDivertSendFn = unsafe extern "C" fn(
    handle: Handle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const Address,
) -> Bool;

/// `WinDivertSendEx` signature.
pub type WinDivertSendExFn = unsafe extern "C" fn(
    handle: Handle,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    flags: u64,
    addr: *const Address,
    addr_len: u32,
    overlapped: *mut Overlapped,
) -> Bool;

/// `WinDivertShutdown` signature.
pub type WinDivertShutdownFn = unsafe extern "C" fn(handle: Handle, how: Shutdown) -> Bool;

/// `WinDivertClose` signature.
pub type WinDivertCloseFn = unsafe extern "C" fn(handle: Handle) -> Bool;

/// `WinDivertSetParam` signature.
pub type WinDivertSetParamFn =
    unsafe extern "C" fn(handle: Handle, param: Param, value: u64) -> Bool;

/// `WinDivertGetParam` signature.
pub type WinDivertGetParamFn =
    unsafe extern "C" fn(handle: Handle, param: Param, value: *mut u64) -> Bool;

/// `WinDivertHelperCalcChecksums` signature.
pub type WinDivertHelperCalcChecksumsFn = unsafe extern "C" fn(
    packet: *mut c_void,
    packet_len: u32,
    addr: *mut Address,
    flags: u64,
) -> Bool;

/// `GetLastError` signature: `kernel32`, not a WinDivert export.
///
/// The adapter calls it immediately after a failing WinDivert call, while the
/// calling thread's last-error slot still holds that call's code.
pub type WinDivertGetLastErrorFn = unsafe extern "system" fn() -> u32;
