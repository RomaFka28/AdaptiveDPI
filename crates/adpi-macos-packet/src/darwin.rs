//! Darwin/XNU primitives strictly isolating all `unsafe` syscalls:
//! - `utun` control socket (`PF_SYSTEM`/`SYSPROTO_CONTROL`/`UTUN_CONTROL_NAME`)
//! - 4-byte big-endian `AF_INET` framing
//! - `SOCK_RAW` + `IP_HDRINCL` + `IP_BOUND_IF` with Darwin host-byte-order `ip_len`/`ip_off`
//! - Irreversible privilege drop (`setgroups` → `setgid` → `setuid`)

use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;

/// Darwin `AF_INET` protocol family header value (4-byte big-endian on `utunX`).
pub const DARWIN_AF_INET: u32 = 2;
/// Darwin `AF_INET6` protocol family header value (note: 30 on Darwin, NOT 10 like Linux).
pub const DARWIN_AF_INET6: u32 = 30;
/// BPF data-link type for BSD loopback encapsulation (4-byte host-order AF header).
pub const DLT_NULL: u32 = 0;
/// BPF data-link type for Ethernet (14-byte header).
pub const DLT_EN10MB: u32 = 1;

/// Minimum size of Darwin `struct bpf_hdr` (`timeval32` 8B + `caplen` 4B + `datalen` 4B + `hdrlen` 2B).
const DARWIN_BPF_HDR_MIN_LEN: usize = 18;
/// Ethernet II header length.
const ETH_HDR_LEN: usize = 14;
/// EtherType for IPv4.
const ETH_TYPE_IPV4: u16 = 0x0800;

/// Align a byte length up to a 4-byte boundary (`BPF_WORDALIGN` on Darwin).
#[inline]
const fn bpf_wordalign(x: usize) -> usize {
    (x.saturating_add(3)) & !3
}

/// Parse all IPv4 packets from a raw Darwin BPF read buffer.
///
/// Supports `DLT_EN10MB` (14-byte Ethernet header with EtherType `0x0800`) and
/// `DLT_NULL` (4-byte native-endian `AF_INET` header).
#[must_use]
pub fn parse_bpf_ipv4_packets(buf: &[u8], dlt: u32) -> Vec<&[u8]> {
    let mut packets = Vec::new();
    let mut offset = 0usize;

    while offset.saturating_add(DARWIN_BPF_HDR_MIN_LEN) <= buf.len() {
        let hdr = &buf[offset..];
        let caplen = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let hdrlen = u16::from_ne_bytes([hdr[16], hdr[17]]) as usize;
        if hdrlen < DARWIN_BPF_HDR_MIN_LEN {
            break;
        }
        let Some(pkt_start) = offset.checked_add(hdrlen) else {
            break;
        };
        let Some(pkt_end) = pkt_start.checked_add(caplen) else {
            break;
        };
        if pkt_end > buf.len() {
            break;
        }
        let frame = &buf[pkt_start..pkt_end];
        match dlt {
            DLT_EN10MB if frame.len() >= ETH_HDR_LEN + 20 => {
                let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
                if ethertype == ETH_TYPE_IPV4 && (frame[ETH_HDR_LEN] >> 4) == 4 {
                    packets.push(&frame[ETH_HDR_LEN..]);
                }
            }
            DLT_NULL if frame.len() >= 4 + 20 => {
                let af = u32::from_ne_bytes([frame[0], frame[1], frame[2], frame[3]]);
                if af == DARWIN_AF_INET && (frame[4] >> 4) == 4 {
                    packets.push(&frame[4..]);
                }
            }
            _ => {}
        }

        let Some(record_len) = hdrlen.checked_add(caplen) else {
            break;
        };
        let step = bpf_wordalign(record_len);
        if step == 0 {
            break;
        }
        let Some(next) = offset.checked_add(step) else {
            break;
        };
        offset = next;
    }

    packets
}

/// Prefix a raw IPv4 packet with Darwin's 4-byte big-endian `AF_INET` header.
#[must_use]
pub fn encode_utun_ipv4(ip_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + ip_packet.len());
    out.extend_from_slice(&DARWIN_AF_INET.to_be_bytes());
    out.extend_from_slice(ip_packet);
    out
}

/// Strip Darwin's 4-byte big-endian protocol header, returning `Some(ip_packet)`
/// only for IPv4 packets.
#[must_use]
pub fn decode_utun_ipv4(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 4 + 20 {
        return None;
    }
    let af = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    if af != DARWIN_AF_INET {
        return None;
    }
    Some(&frame[4..])
}

/// Convert an IPv4 packet's `ip_len` and `ip_off` fields from network byte order
/// to host byte order as required by Darwin/XNU `SOCK_RAW` + `IP_HDRINCL`.
#[must_use]
pub fn prepare_ipv4_for_darwin_raw(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    let mut out = packet.to_vec();
    let ip_len_net = u16::from_be_bytes([out[2], out[3]]);
    let ip_off_net = u16::from_be_bytes([out[6], out[7]]);
    out[2..4].copy_from_slice(&ip_len_net.to_ne_bytes());
    out[6..8].copy_from_slice(&ip_off_net.to_ne_bytes());
    Some(out)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod sys {
    use super::*;
    use std::mem;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    const AF_SYS_CONTROL: u16 = 2;
    const SYSPROTO_CONTROL: libc::c_int = 2;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    /// Ephemeral `utunX` socket. Dropping it closes the fd and causes XNU to
    /// automatically destroy `utunX` and all `-interface utunX` routes.
    pub struct UtunDevice {
        fd: OwnedFd,
        ifname: String,
    }

    impl UtunDevice {
        /// Open a new kernel-assigned `utunX` interface with `FD_CLOEXEC`.
        ///
        /// # Errors
        ///
        /// Returns an OS error if not running as root or kernel refuses.
        pub fn open() -> io::Result<Self> {
            // SAFETY: standard Darwin PF_SYSTEM control socket creation.
            let raw = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created valid fd owned exclusively by us.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: setting FD_CLOEXEC prevents child processes from keeping utun alive.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0; 96],
            };
            info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
            // SAFETY: `info` matches Darwin `struct ctl_info` layout.
            if unsafe { libc::ioctl(fd.as_raw_fd(), CTLIOCGINFO, &mut info) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let addr = SockaddrCtl {
                sc_len: mem::size_of::<SockaddrCtl>() as u8,
                sc_family: libc::AF_SYSTEM as u8,
                ss_sysaddr: AF_SYS_CONTROL,
                sc_id: info.ctl_id,
                sc_unit: 0,
                sc_reserved: [0; 5],
            };
            // SAFETY: `addr` matches Darwin `struct sockaddr_ctl` layout and length.
            if unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&addr as *const SockaddrCtl).cast::<libc::sockaddr>(),
                    mem::size_of::<SockaddrCtl>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }

            let mut name_buf = [0u8; 32];
            let mut name_len = name_buf.len() as libc::socklen_t;
            // SAFETY: `name_buf` is valid writable storage of size `name_len`.
            if unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    SYSPROTO_CONTROL,
                    UTUN_OPT_IFNAME,
                    name_buf.as_mut_ptr().cast(),
                    &mut name_len,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            let ifname = CStr::from_bytes_until_nul(&name_buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid utun name"))?
                .to_string_lossy()
                .into_owned();
            Ok(Self { fd, ifname })
        }

        /// Assigned interface name (e.g. `utun11`).
        #[must_use]
        pub fn ifname(&self) -> &str {
            &self.ifname
        }

        /// Read one framed packet from `utunX`.
        pub fn read_frame(&self, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: `buf` is valid writable storage and fd is owned.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }

        /// Write one IPv4 packet to `utunX` with the 4-byte big-endian `AF_INET` prefix.
        pub fn write_ipv4(&self, ip_packet: &[u8]) -> io::Result<usize> {
            let frame = encode_utun_ipv4(ip_packet);
            // SAFETY: `frame` is a valid initialized buffer and fd is owned.
            let n = unsafe { libc::write(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    const BIOCGBLEN: libc::c_ulong = 0x4004_4266;
    const BIOCGDLT: libc::c_ulong = 0x4004_426a;
    const BIOCSETIF: libc::c_ulong = 0x8020_426c;
    const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270;
    const BIOCSSEESENT: libc::c_ulong = 0x8004_4277;

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_ifru: [u8; 16],
    }

    /// Read-only Darwin BPF capture device bound to a physical interface.
    pub struct BpfReader {
        fd: OwnedFd,
        dlt: u32,
        buf_len: usize,
    }

    impl BpfReader {
        /// Open the first available `/dev/bpf0..64`, bind it to `ifname`,
        /// enable immediate delivery, disable outbound capture, and query
        /// buffer length and data-link type.
        ///
        /// # Errors
        ///
        /// Returns an OS error if privileges are missing, no BPF device is
        /// available, or interface binding fails.
        pub fn open(ifname: &str) -> io::Result<Self> {
            Self::open_with_options(ifname, false)
        }

        /// Open the first available `/dev/bpf0..64`, bind it to `ifname`,
        /// enable immediate delivery, configure outbound capture (`BIOCSSEESENT`),
        /// and query buffer length and data-link type.
        ///
        /// # Errors
        ///
        /// Returns an OS error if privileges are missing, no BPF device is
        /// available, or interface binding fails.
        pub fn open_with_options(ifname: &str, see_sent: bool) -> io::Result<Self> {
            let name_bytes = ifname.as_bytes();
            if name_bytes.is_empty()
                || name_bytes.len() >= libc::IFNAMSIZ
                || name_bytes.contains(&0)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid interface name for BPF",
                ));
            }

            let mut opened: Option<OwnedFd> = None;
            let mut last_err =
                io::Error::new(io::ErrorKind::NotFound, "no available /dev/bpf device");
            for i in 0..64 {
                let path = format!("/dev/bpf{i}\0");
                // SAFETY: `path` is a valid NUL-terminated device path.
                let raw = unsafe { libc::open(path.as_ptr().cast(), libc::O_RDONLY) };
                if raw >= 0 {
                    // SAFETY: `raw` is a newly created valid fd owned exclusively by us.
                    opened = Some(unsafe { OwnedFd::from_raw_fd(raw) });
                    break;
                }
                let err = io::Error::last_os_error();
                let retryable = err.raw_os_error() == Some(libc::EBUSY);
                last_err = err;
                if !retryable {
                    return Err(last_err);
                }
            }
            let fd = opened.ok_or(last_err)?;

            // SAFETY: setting FD_CLOEXEC prevents child processes from inheriting the BPF fd.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut ifr = IfReq {
                ifr_name: [0u8; libc::IFNAMSIZ],
                ifr_ifru: [0u8; 16],
            };
            ifr.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);
            // SAFETY: `ifr` matches Darwin `struct ifreq` layout (32 bytes).
            if unsafe { libc::ioctl(fd.as_raw_fd(), BIOCSETIF, &ifr) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut immediate: u32 = 1;
            // SAFETY: `BIOCIMMEDIATE` takes a pointer to `u_int`.
            if unsafe { libc::ioctl(fd.as_raw_fd(), BIOCIMMEDIATE, &mut immediate) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut seesent: u32 = u32::from(see_sent);
            // SAFETY: `BIOCSSEESENT` takes a pointer to `u_int`.
            if unsafe { libc::ioctl(fd.as_raw_fd(), BIOCSSEESENT, &mut seesent) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut buf_len: u32 = 0;
            // SAFETY: `BIOCGBLEN` writes a `u_int` into `buf_len`.
            if unsafe { libc::ioctl(fd.as_raw_fd(), BIOCGBLEN, &mut buf_len) } < 0 {
                return Err(io::Error::last_os_error());
            }
            if buf_len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "BIOCGBLEN returned 0",
                ));
            }

            let mut dlt: u32 = 0;
            // SAFETY: `BIOCGDLT` writes a `u_int` into `dlt`.
            if unsafe { libc::ioctl(fd.as_raw_fd(), BIOCGDLT, &mut dlt) } < 0 {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                fd,
                dlt,
                buf_len: buf_len as usize,
            })
        }

        /// Underlying raw file descriptor for readiness polling.
        #[must_use]
        pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
            self.fd.as_raw_fd()
        }

        /// Data-link type returned by `BIOCGDLT` (e.g. `DLT_EN10MB` or `DLT_NULL`).
        #[must_use]
        pub fn dlt(&self) -> u32 {
            self.dlt
        }

        /// Required buffer length returned by `BIOCGBLEN`.
        #[must_use]
        pub fn buf_len(&self) -> usize {
            self.buf_len
        }

        /// Read a raw batch of BPF-framed records into `buf`.
        pub fn read_raw(&self, buf: &mut [u8]) -> io::Result<usize> {
            // SAFETY: `buf` is valid writable storage and fd is owned.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    /// Raw IPv4 injector bound strictly to a physical egress interface (`IP_BOUND_IF`).
    pub struct RawInjector {
        fd: OwnedFd,
    }

    impl RawInjector {
        /// Open a `SOCK_RAW` + `IP_HDRINCL` socket pinned to `egress_ifindex`.
        ///
        /// # Errors
        ///
        /// Returns an OS error if privileges are missing or interface binding fails.
        pub fn open(egress_ifindex: u32) -> io::Result<Self> {
            if egress_ifindex == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "egress_ifindex must be non-zero",
                ));
            }
            // SAFETY: standard raw IPv4 socket creation.
            let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a newly created valid fd owned exclusively by us.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: prevent fd inheritance.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }

            let one: libc::c_int = 1;
            // SAFETY: standard IP_HDRINCL setsockopt.
            if unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_HDRINCL,
                    (&one as *const libc::c_int).cast(),
                    mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: pin strictly to physical egress interface (prevents utun routing loops).
            if unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_BOUND_IF,
                    (&egress_ifindex as *const u32).cast(),
                    mem::size_of::<u32>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }

            Ok(Self { fd })
        }

        /// Transmit one raw IPv4 packet (converts `ip_len`/`ip_off` to Darwin host order).
        pub fn send_ipv4(&self, packet: &[u8], dst: Ipv4Addr) -> io::Result<usize> {
            let darwin_pkt = prepare_ipv4_for_darwin_raw(packet).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv4 packet")
            })?;
            let sin = libc::sockaddr_in {
                sin_len: mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as u8,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(dst.octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `darwin_pkt` and `sin` are valid initialized buffers.
            let n = unsafe {
                libc::sendto(
                    self.fd.as_raw_fd(),
                    darwin_pkt.as_ptr().cast(),
                    darwin_pkt.len(),
                    0,
                    (&sin as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    /// Irreversibly drop root privileges to `(uid, gid)` and verify re-escalation fails.
    pub fn drop_privileges(uid: u32, gid: u32) -> io::Result<()> {
        if uid == 0 || gid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to drop privileges to uid/gid 0",
            ));
        }
        // SAFETY: clearing supplementary groups while running as root (0, null is valid).
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: dropping primary group ID to the validated non-zero `gid`.
        if unsafe { libc::setgid(gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: dropping user ID to the validated non-zero `uid`.
        if unsafe { libc::setuid(uid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: verify irreversible drop by confirming `setuid(0)` fails.
        if unsafe { libc::setuid(0) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "privilege drop verification failed: setuid(0) succeeded",
            ));
        }
        Ok(())
    }

    /// Look up interface index for `name`.
    #[must_use]
    pub fn if_nametoindex(name: &str) -> u32 {
        let Ok(c) = std::ffi::CString::new(name) else {
            return 0;
        };
        // SAFETY: valid NUL-terminated interface name.
        unsafe { libc::if_nametoindex(c.as_ptr()) }
    }

    /// Wait up to `timeout_ms` milliseconds for `fd` to become readable using `poll(2)`.
    ///
    /// Returns `true` if `POLLIN` (or hangup/error) is signaled, or `false` on timeout/interrupt.
    #[must_use]
    pub fn poll_readable(fd: std::os::fd::RawFd, timeout_ms: i32) -> bool {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid initialized `struct pollfd` with length 1.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bpf_ipv4_packets_en10mb_extracts_ipv4() {
        let mut eth_ipv4 = vec![0u8; 14 + 20];
        // EtherType 0x0800 (IPv4)
        eth_ipv4[12] = 0x08;
        eth_ipv4[13] = 0x00;
        // Minimal IPv4 header
        eth_ipv4[14] = 0x45;
        eth_ipv4[16..18].copy_from_slice(&20u16.to_be_bytes());
        eth_ipv4[26..30].copy_from_slice(&[93, 184, 216, 34]);
        eth_ipv4[30..34].copy_from_slice(&[192, 168, 1, 50]);

        let hdr_len: u16 = 20; // BPF_WORDALIGN(18)
        let cap_len = eth_ipv4.len() as u32;
        let mut buf = vec![0u8; usize::from(hdr_len)];
        buf[8..12].copy_from_slice(&cap_len.to_ne_bytes());
        buf[12..16].copy_from_slice(&cap_len.to_ne_bytes());
        buf[16..18].copy_from_slice(&hdr_len.to_ne_bytes());
        buf.extend_from_slice(&eth_ipv4);
        // Pad to 4-byte BPF_WORDALIGN boundary.
        while buf.len() % 4 != 0 {
            buf.push(0);
        }

        let pkts = parse_bpf_ipv4_packets(&buf, DLT_EN10MB);
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0], &eth_ipv4[14..]);
    }
}
