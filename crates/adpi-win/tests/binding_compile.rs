//! Compile-only and layout assertions for the WinDivert 2.2.2 binding.
//!
//! Nothing here loads `WinDivert.dll`, opens a handle or needs
//! `WinDivert.lib`: the binding has no `#[link]` attribute, so these tests only
//! exercise Rust's compile-time ABI checking and `offset_of!`.

use std::ffi::{c_char, c_void, CString};
use std::mem::{align_of, offset_of, size_of};

use adpi_win::binding::{
    self, Address, AddressBody, Bool, DataFlow, DataNetwork, DataReflect, DataSocket, Handle,
    Ipv4Hdr, Ipv6Hdr, Layer, Overlapped, TcpHdr, UdpHdr,
};

#[test]
fn address_layout_matches_windivert_2_2_2() {
    assert_eq!(size_of::<Address>(), 80, "WINDIVERT_ADDRESS is 80 bytes");
    assert_eq!(align_of::<Address>(), 8);
    assert_eq!(offset_of!(Address, timestamp), 0);
    assert_eq!(offset_of!(Address, flags), 8);
    assert_eq!(offset_of!(Address, reserved2), 12);
    assert_eq!(offset_of!(Address, body), 16);
    assert_eq!(size_of::<AddressBody>(), 64);
    assert_eq!(align_of::<AddressBody>(), 8);
}

#[test]
fn address_payload_variants_fit_the_union() {
    assert_eq!(size_of::<DataNetwork>(), 8);
    assert_eq!(size_of::<DataFlow>(), 64);
    assert_eq!(size_of::<DataSocket>(), 64);
    assert_eq!(size_of::<DataReflect>(), 32);

    assert_eq!(offset_of!(DataReflect, timestamp), 0);
    assert_eq!(offset_of!(DataReflect, process_id), 8);
    assert_eq!(offset_of!(DataReflect, layer), 12);
    assert_eq!(offset_of!(DataReflect, flags), 16);
    assert_eq!(offset_of!(DataReflect, priority), 24);
}

#[test]
fn address_bitfield_accessors_match_the_c_header() {
    // Layer 0 (network), event 0 (packet), outbound and impostor set.
    let address = Address {
        timestamp: 42,
        flags: 1 << 17 | 1 << 19,
        ..Address::default()
    };

    assert_eq!(address.layer(), binding::layer::NETWORK);
    assert_eq!(address.event(), binding::event::NETWORK_PACKET);
    assert!(address.outbound());
    assert!(address.impostor());
    assert!(!address.sniffed());
    assert!(!address.loopback());
    assert!(!address.is_ipv6());
    assert!(!address.ip_checksum());
    assert!(!address.tcp_checksum());
    assert!(!address.udp_checksum());

    let address = Address {
        flags: 3 | 4 << 8 | 1 << 16 | 1 << 18 | 1 << 20 | 1 << 21 | 1 << 22 | 1 << 23,
        ..Address::default()
    };
    assert_eq!(address.layer(), 3);
    assert_eq!(address.event(), 4);
    assert!(address.sniffed());
    assert!(address.loopback());
    assert!(address.is_ipv6());
    assert!(address.ip_checksum());
    assert!(address.tcp_checksum());
    assert!(address.udp_checksum());
}

#[test]
fn ipv4_and_tcp_headers_are_twenty_bytes() {
    assert_eq!(size_of::<Ipv4Hdr>(), 20);
    assert_eq!(align_of::<Ipv4Hdr>(), 4);
    assert_eq!(offset_of!(Ipv4Hdr, length), 2);
    assert_eq!(offset_of!(Ipv4Hdr, id), 4);
    assert_eq!(offset_of!(Ipv4Hdr, frag_off), 6);
    assert_eq!(offset_of!(Ipv4Hdr, ttl), 8);
    assert_eq!(offset_of!(Ipv4Hdr, protocol), 9);
    assert_eq!(offset_of!(Ipv4Hdr, checksum), 10);
    assert_eq!(offset_of!(Ipv4Hdr, src_addr), 12);
    assert_eq!(offset_of!(Ipv4Hdr, dst_addr), 16);

    assert_eq!(size_of::<TcpHdr>(), 20);
    assert_eq!(offset_of!(TcpHdr, dst_port), 2);
    assert_eq!(offset_of!(TcpHdr, seq_num), 4);
    assert_eq!(offset_of!(TcpHdr, ack_num), 8);
    assert_eq!(offset_of!(TcpHdr, flags), 12);
    assert_eq!(offset_of!(TcpHdr, window), 14);
    assert_eq!(offset_of!(TcpHdr, checksum), 16);
    assert_eq!(offset_of!(TcpHdr, urg_ptr), 18);

    assert_eq!(size_of::<UdpHdr>(), 8);
    assert_eq!(size_of::<Ipv6Hdr>(), 40);

    assert_eq!(size_of::<Overlapped>(), 32);
    assert_eq!(offset_of!(Overlapped, offset), 16);
    assert_eq!(offset_of!(Overlapped, h_event), 24);
}

#[test]
fn header_bitfields_are_lsb_first() {
    let ip = Ipv4Hdr {
        version_and_header_length: 0x45,
        ..Ipv4Hdr::default()
    };
    assert_eq!(ip.version(), 4);
    assert_eq!(ip.header_length(), 5);
    assert_eq!(ip.header_length_bytes(), 20);

    let tcp = TcpHdr {
        flags: 0x1250,
        ..TcpHdr::default()
    };
    assert_eq!(tcp.header_length(), 5);
    assert_eq!(tcp.header_length_bytes(), 20);
    assert!(tcp.syn());
    assert!(tcp.ack());
    assert!(!tcp.fin());
    assert!(!tcp.rst());
    assert!(!tcp.psh());
    assert!(!tcp.urg());
}

#[test]
fn ipv6_version_is_read_from_the_high_nibble() {
    let ipv6 = Ipv6Hdr {
        traffic_class0_and_version: 0x60,
        ..Ipv6Hdr::default()
    };
    assert_eq!(ipv6.version(), 6, "IPv6 first byte 0x60 is version 6");

    let top_nibble_four = Ipv6Hdr {
        traffic_class0_and_version: 0x45,
        ..Ipv6Hdr::default()
    };
    assert_eq!(
        top_nibble_four.version(),
        4,
        "version lives in the high nibble, not the low one"
    );
}

#[test]
fn function_pointer_types_accept_c_abi_functions() {
    // Compile-time proof: these extern declarations have exactly the alias
    // types. They are never referenced at run time, so no symbol is required
    // from WinDivert.lib or WinDivert.dll.
    const _: binding::WinDivertOpenFn = binding::WinDivertOpen;
    const _: binding::WinDivertRecvFn = binding::WinDivertRecv;
    const _: binding::WinDivertRecvExFn = binding::WinDivertRecvEx;
    const _: binding::WinDivertSendFn = binding::WinDivertSend;
    const _: binding::WinDivertSendExFn = binding::WinDivertSendEx;
    const _: binding::WinDivertShutdownFn = binding::WinDivertShutdown;
    const _: binding::WinDivertCloseFn = binding::WinDivertClose;
    const _: binding::WinDivertSetParamFn = binding::WinDivertSetParam;
    const _: binding::WinDivertGetParamFn = binding::WinDivertGetParam;
    const _: binding::WinDivertHelperCalcChecksumsFn = binding::WinDivertHelperCalcChecksums;

    // And plain Rust functions with the same shape are valid fakes for tests
    // that never touch the driver.
    extern "C" fn fake_open(
        _filter: *const c_char,
        _layer: Layer,
        _priority: i16,
        _flags: u64,
    ) -> Handle {
        std::ptr::null_mut()
    }
    extern "C" fn fake_close(_handle: Handle) -> Bool {
        binding::FALSE
    }

    let _: binding::WinDivertOpenFn = fake_open;
    let _: binding::WinDivertCloseFn = fake_close;
}

#[test]
fn bool_and_handle_match_the_windows_abi() {
    assert_eq!(size_of::<Bool>(), 4, "Windows BOOL is a 32-bit int");
    assert_eq!(size_of::<Handle>(), 8, "HANDLE is pointer sized on x64");
    assert_eq!(size_of::<*mut c_void>(), 8);
    assert_eq!(binding::TRUE, 1);
    assert_eq!(binding::FALSE, 0);
}

#[test]
fn constants_match_the_header() {
    assert_eq!(
        (binding::layer::NETWORK, binding::layer::NETWORK_FORWARD),
        (0, 1)
    );
    assert_eq!((binding::layer::FLOW, binding::layer::SOCKET), (2, 3));
    assert_eq!(binding::layer::REFLECT, 4);

    assert_eq!(binding::param::QUEUE_LENGTH, 0);
    assert_eq!(binding::param::QUEUE_TIME, 1);
    assert_eq!(binding::param::QUEUE_SIZE, 2);
    assert_eq!(binding::param::VERSION_MAJOR, 3);
    assert_eq!(binding::param::VERSION_MINOR, 4);
    assert_eq!(binding::param::MAX, binding::param::VERSION_MINOR);

    assert_eq!(binding::flag::SNIFF, 0x0001);
    assert_eq!(binding::flag::DROP, 0x0002);
    assert_eq!(binding::flag::RECV_ONLY, 0x0004);
    assert_eq!(binding::flag::SEND_ONLY, 0x0008);
    assert_eq!(binding::flag::NO_INSTALL, 0x0010);
    assert_eq!(binding::flag::FRAGMENTS, 0x0020);

    assert_eq!(binding::shutdown::RECV, 0x1);
    assert_eq!(binding::shutdown::SEND, 0x2);
    assert_eq!(binding::shutdown::BOTH, 0x3);
    assert_eq!(binding::shutdown::MAX, binding::shutdown::BOTH);

    assert_eq!(binding::event::NETWORK_PACKET, 0);
    assert_eq!(binding::event::FLOW_ESTABLISHED, 1);
    assert_eq!(binding::event::FLOW_DELETED, 2);
    assert_eq!(binding::event::SOCKET_BIND, 3);
    assert_eq!(binding::event::SOCKET_CONNECT, 4);
    assert_eq!(binding::event::SOCKET_LISTEN, 5);
    assert_eq!(binding::event::SOCKET_ACCEPT, 6);
    assert_eq!(binding::event::SOCKET_CLOSE, 7);
    assert_eq!(binding::event::REFLECT_OPEN, 8);
    assert_eq!(binding::event::REFLECT_CLOSE, 9);

    assert_eq!(binding::helper_flag::NO_IP_CHECKSUM, 1);
    assert_eq!(binding::helper_flag::NO_ICMP_CHECKSUM, 2);
    assert_eq!(binding::helper_flag::NO_ICMPV6_CHECKSUM, 4);
    assert_eq!(binding::helper_flag::NO_TCP_CHECKSUM, 8);
    assert_eq!(binding::helper_flag::NO_UDP_CHECKSUM, 16);
}

/// Resolves to the inherent `true` only when `T: Copy`; otherwise the trait
/// default `false` wins. This gives a compile-time negative assertion.
struct CopyProbe<T>(core::marker::PhantomData<T>);

trait CopyProbeFallback {
    const IS_COPY: bool = false;
}

impl<T> CopyProbeFallback for CopyProbe<T> {}

#[allow(dead_code)]
impl<T: Copy> CopyProbe<T> {
    const IS_COPY: bool = true;
}

#[test]
fn overlapped_is_not_copy() {
    // A pending overlapped I/O is owned by the kernel in place. Duplicating the
    // value would let two owners believe they hold the same operation, so the
    // binding must never implement Copy (or Clone).
    const {
        assert!(
            !<CopyProbe<Overlapped>>::IS_COPY,
            "Overlapped must not implement Copy"
        );
        assert!(
            <CopyProbe<u32>>::IS_COPY,
            "the Copy probe itself must detect Copy types"
        );
    }
}

#[test]
fn filter_cstring_is_nul_terminated_without_calling_ffi() {
    let filter = CString::new("tcp.DstPort == 80 and tcp.Syn").expect("filter has no NUL");
    let with_nul = filter.as_bytes_with_nul();

    assert_eq!(with_nul.len(), filter.as_bytes().len() + 1);
    assert_eq!(with_nul.last(), Some(&0));

    let raw: *const c_char = filter.as_ptr();
    assert!(!raw.is_null());

    let err = CString::new("tcp.DstPort == 80\0 and tcp.Syn").expect_err("interior NUL");
    assert_eq!(err.nul_position(), 17);
}

#[test]
fn pure_crates_do_not_depend_on_the_windows_adapter() {
    let crates_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("adpi-win lives under crates/");

    for crate_name in ["adpi-model", "adpi-core"] {
        let manifest = crates_dir.join(crate_name).join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest)
            .unwrap_or_else(|error| panic!("read {}: {error}", manifest.display()));

        for forbidden in [
            "adpi-win",
            "windivert",
            "windivert-sys",
            "winapi",
            "windows",
        ] {
            assert!(
                !text.to_lowercase().contains(forbidden),
                "{crate_name} must not reference {forbidden}"
            );
        }
    }
}
