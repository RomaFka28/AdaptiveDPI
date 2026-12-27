//! Network adapter and default-route VPN classification for AdaptiveDPI.
//!
//! Used by the optional `vpn_auto_pause` watcher in `adpi-service` to pause
//! packet transformation when a third-party full-tunnel VPN owns the default
//! IPv4 route. Clash Verge / Mihomo TUN adapters are classified separately so
//! they never trigger auto-pause.

use std::net::Ipv4Addr;

/// Public IPv4 probe targets used to inspect the active default route.
pub const ROUTE_PROBE_IPS: [Ipv4Addr; 5] = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(142, 250, 185, 78),
    Ipv4Addr::new(162, 159, 135, 232),
];

/// Loopback interface type (`IF_TYPE_SOFTWARE_LOOPBACK`).
const IF_TYPE_LOOPBACK: u32 = 24;

/// Classification of an active virtual network adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VpnKind {
    /// Clash Verge / Mihomo TUN interface (coexists with AdaptiveDPI).
    ClashVerge,
    /// Third-party full-tunnel VPN interface.
    FullTunnelVpn,
}

/// Snapshot of one network adapter reported by the OS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdapterInfo {
    /// IPv4 interface index.
    pub if_index: u32,
    /// IANA interface type (`IF_TYPE_*`).
    pub if_type: u32,
    /// True when operational status is `IfOperStatusUp`.
    pub oper_up: bool,
    /// Internal adapter name / GUID.
    pub name: String,
    /// User-visible adapter friendly name.
    pub friendly_name: String,
    /// Driver description.
    pub description: String,
}

/// Result of one VPN / default-route probe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VpnProbeReport {
    /// True when the OS probe completed without error.
    pub checked: bool,
    /// Friendly names (or descriptions) of active Clash Verge / Mihomo adapters.
    pub clash_verge_adapters: Vec<String>,
    /// Friendly names (or descriptions) of active third-party VPN adapters.
    pub vpn_adapters: Vec<String>,
    /// True when at least one probe IP routes over a `FullTunnelVpn` adapter.
    pub best_route_via_vpn: bool,
    /// True when at least one probe IP routes over a `ClashVerge` adapter.
    pub best_route_via_clash: bool,
}

impl VpnProbeReport {
    /// Returns true only when a checked probe confirms a third-party VPN owns
    /// the best route and Clash Verge / Mihomo does not.
    #[must_use]
    pub const fn should_auto_pause(&self) -> bool {
        self.checked && self.best_route_via_vpn && !self.best_route_via_clash
    }
}

/// Pseudo-tunnel substrings that are never treated as full-tunnel VPNs.
const IGNORED_ADAPTER_MARKERS: &[&str] = &["teredo", "isatap", "6to4", "iphttpsinterface"];

/// Clash Verge / Mihomo markers (checked before generic `wintun`).
const CLASH_VERGE_MARKERS: &[&str] = &["mihomo", "clash", "verge", "meta tunnel"];

/// Third-party VPN markers.
const FULL_TUNNEL_VPN_MARKERS: &[&str] = &[
    "wireguard",
    "wintun",
    "openvpn",
    "tap-windows",
    "amnezia",
    "proton",
    "mullvad",
    "nordlynx",
    "surfshark",
    "outline",
    "sing-box",
    "xray",
    "v2ray",
    "nekoray",
    "fortinet",
    "cisco anyconnect",
    "globalprotect",
    "tailscale",
    "zerotier",
    "softether",
    "radmin vpn",
    "wan miniport (ikev2",
    "wan miniport (l2tp",
    "wan miniport (pptp",
    "wan miniport (sstp",
];

/// Classifies one adapter as Clash Verge, a third-party VPN, or neither.
#[must_use]
pub fn classify_adapter(adapter: &AdapterInfo) -> Option<VpnKind> {
    if !adapter.oper_up || adapter.if_type == IF_TYPE_LOOPBACK {
        return None;
    }
    let haystack = format!(
        "{}\n{}\n{}",
        adapter.name.to_ascii_lowercase(),
        adapter.friendly_name.to_ascii_lowercase(),
        adapter.description.to_ascii_lowercase()
    );
    if IGNORED_ADAPTER_MARKERS
        .iter()
        .any(|marker| haystack.contains(marker))
    {
        return None;
    }
    if CLASH_VERGE_MARKERS
        .iter()
        .any(|marker| haystack.contains(marker))
    {
        return Some(VpnKind::ClashVerge);
    }
    if FULL_TUNNEL_VPN_MARKERS
        .iter()
        .any(|marker| haystack.contains(marker))
    {
        return Some(VpnKind::FullTunnelVpn);
    }
    None
}

fn adapter_label(adapter: &AdapterInfo) -> String {
    if !adapter.friendly_name.trim().is_empty() {
        adapter.friendly_name.trim().to_owned()
    } else if !adapter.description.trim().is_empty() {
        adapter.description.trim().to_owned()
    } else {
        adapter.name.trim().to_owned()
    }
}

/// Evaluates classified adapters against best-route interface indices.
#[must_use]
pub fn evaluate_vpn_state(
    adapters: &[AdapterInfo],
    best_route_if_indices: &[u32],
) -> VpnProbeReport {
    let mut clash_verge_adapters = Vec::new();
    let mut vpn_adapters = Vec::new();
    let mut best_route_via_clash = false;
    let mut best_route_via_vpn = false;

    for adapter in adapters {
        let Some(kind) = classify_adapter(adapter) else {
            continue;
        };
        let label = adapter_label(adapter);
        let routed = best_route_if_indices.contains(&adapter.if_index);
        match kind {
            VpnKind::ClashVerge => {
                if !clash_verge_adapters.contains(&label) {
                    clash_verge_adapters.push(label);
                }
                if routed {
                    best_route_via_clash = true;
                }
            }
            VpnKind::FullTunnelVpn => {
                if !vpn_adapters.contains(&label) {
                    vpn_adapters.push(label);
                }
                if routed {
                    best_route_via_vpn = true;
                }
            }
        }
    }

    VpnProbeReport {
        checked: true,
        clash_verge_adapters,
        vpn_adapters,
        best_route_via_vpn,
        best_route_via_clash,
    }
}

/// Port for probing active VPN adapters and default routes.
pub trait VpnProber: Send + Sync {
    /// Runs one probe and returns a fail-safe report (`checked: false` on error).
    fn probe(&self) -> VpnProbeReport;
}

/// Deterministic prober returning a fixed [`VpnProbeReport`] for tests.
#[derive(Clone, Debug)]
pub struct StaticVpnProber(VpnProbeReport);

impl StaticVpnProber {
    /// Creates a prober that always returns `report`.
    #[must_use]
    pub const fn new(report: VpnProbeReport) -> Self {
        Self(report)
    }
}

impl VpnProber for StaticVpnProber {
    fn probe(&self) -> VpnProbeReport {
        self.0.clone()
    }
}

/// OS-backed prober querying `iphlpapi.dll` on Windows.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemVpnProber;

impl VpnProber for SystemVpnProber {
    fn probe(&self) -> VpnProbeReport {
        probe_system()
    }
}

#[cfg(not(windows))]
fn probe_system() -> VpnProbeReport {
    VpnProbeReport::default()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win_probe {
    use std::collections::BTreeSet;
    use std::ffi::c_void;
    use std::io;
    use std::path::Path;
    use std::ptr;
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_FILE_NOT_FOUND};
    use windows_sys::Win32::Storage::FileSystem::ReplaceFileW;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    use super::{evaluate_vpn_state, AdapterInfo, VpnProbeReport, ROUTE_PROBE_IPS};

    const AF_INET: u32 = 2;
    const GAA_FLAG_SKIP_UNICAST: u32 = 0x0001;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x0002;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x0004;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x0008;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_OPER_STATUS_UP: i32 = 1;
    const MAX_ADAPTER_BUFFER_BYTES: usize = 4 * 1024 * 1024;
    const MAX_RETRIES: usize = 3;
    const MAX_ADAPTERS: usize = 256;

    #[repr(C)]
    struct IpAdapterAddressesLh {
        length: u32,
        if_index: u32,
        next: *mut IpAdapterAddressesLh,
        adapter_name: *mut u8,
        first_unicast_address: *mut c_void,
        first_anycast_address: *mut c_void,
        first_multicast_address: *mut c_void,
        first_dns_server_address: *mut c_void,
        dns_suffix: *mut u16,
        description: *mut u16,
        friendly_name: *mut u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        forward_type: u32,
        forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: i32,
        dw_forward_metric2: i32,
        dw_forward_metric3: i32,
        dw_forward_metric4: i32,
        dw_forward_metric5: i32,
    }

    type GetAdaptersAddressesFn = unsafe extern "system" fn(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        adapter_addresses: *mut IpAdapterAddressesLh,
        size_pointer: *mut u32,
    ) -> u32;

    type GetBestRouteFn = unsafe extern "system" fn(
        dw_dest_addr: u32,
        dw_source_addr: u32,
        p_best_route: *mut MibIpForwardRow,
    ) -> u32;

    #[derive(Clone, Copy)]
    struct IpHelperApi {
        get_adapters_addresses: GetAdaptersAddressesFn,
        get_best_route: GetBestRouteFn,
    }

    fn load_iphlpapi() -> Option<IpHelperApi> {
        static API: OnceLock<Option<IpHelperApi>> = OnceLock::new();
        *API.get_or_init(|| {
            let name: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
            // SAFETY: `name` is NUL-terminated and `LOAD_LIBRARY_SEARCH_SYSTEM32`
            // restricts loading strictly to System32 to prevent DLL hijacking.
            // The module handle stays loaded for the process lifetime when both
            // exports are found, otherwise it is freed immediately.
            let module = unsafe {
                LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if module.is_null() {
                return None;
            }
            // SAFETY: `module` is valid and export names are NUL-terminated ASCII.
            let gaa_proc =
                unsafe { GetProcAddress(module, c"GetAdaptersAddresses".as_ptr().cast()) };
            // SAFETY: `module` is valid and export names are NUL-terminated ASCII.
            let gbr_proc = unsafe { GetProcAddress(module, c"GetBestRoute".as_ptr().cast()) };
            let (Some(gaa_proc), Some(gbr_proc)) = (gaa_proc, gbr_proc) else {
                // SAFETY: `module` was returned by `LoadLibraryExW` above and is not retained.
                unsafe {
                    FreeLibrary(module);
                }
                return None;
            };
            // SAFETY: Both exports match the documented Win32 signatures for
            // `GetAdaptersAddresses` and `GetBestRoute`, and `module` remains
            // loaded for the lifetime of the process.
            unsafe {
                Some(IpHelperApi {
                    get_adapters_addresses: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        GetAdaptersAddressesFn,
                    >(gaa_proc),
                    get_best_route: std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        GetBestRouteFn,
                    >(gbr_proc),
                })
            }
        })
    }

    unsafe fn c_str_to_string(
        ptr: *const u8,
        buf_start: usize,
        buf_end: usize,
        max_len: usize,
    ) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let addr = ptr as usize;
        if addr < buf_start || addr >= buf_end {
            return String::new();
        }
        let limit = (buf_end - addr).min(max_len);
        let mut len = 0_usize;
        // SAFETY: `addr` is verified within `[buf_start, buf_end)` and `len < limit`
        // keeps every read strictly below `buf_end`.
        while len < limit && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf8_lossy(slice).into_owned()
    }

    unsafe fn wide_str_to_string(
        ptr: *const u16,
        buf_start: usize,
        buf_end: usize,
        max_units: usize,
    ) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let addr = ptr as usize;
        if addr < buf_start || addr >= buf_end || !addr.is_multiple_of(std::mem::align_of::<u16>())
        {
            return String::new();
        }
        let limit = ((buf_end - addr) / std::mem::size_of::<u16>()).min(max_units);
        let mut len = 0_usize;
        // SAFETY: `addr` is 2-byte aligned, verified within `[buf_start, buf_end)`,
        // and `len < limit` keeps every `u16` read strictly below `buf_end`.
        while len < limit && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    fn query_adapters(api: IpHelperApi) -> Option<Vec<AdapterInfo>> {
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut buf_size = 32 * 1024_usize;
        for _ in 0..MAX_RETRIES {
            if buf_size > MAX_ADAPTER_BUFFER_BYTES {
                return None;
            }
            let word_count = buf_size.div_ceil(std::mem::size_of::<u64>());
            let mut buffer = vec![0_u64; word_count];
            let byte_cap = buffer.len() * std::mem::size_of::<u64>();
            let mut out_len = u32::try_from(byte_cap).ok()?;
            // SAFETY: `buffer` is properly aligned for `IpAdapterAddressesLh`
            // (u64 alignment >= pointer alignment on x86_64) and writable for
            // `out_len` bytes.
            let status = unsafe {
                (api.get_adapters_addresses)(
                    AF_INET,
                    flags,
                    ptr::null_mut(),
                    buffer.as_mut_ptr().cast(),
                    &mut out_len,
                )
            };
            if status == ERROR_BUFFER_OVERFLOW {
                buf_size = (out_len as usize).saturating_add(4096);
                continue;
            }
            if status != ERROR_SUCCESS {
                return None;
            }
            let valid_bytes = out_len as usize;
            if valid_bytes > byte_cap {
                return None;
            }
            let buf_start = buffer.as_ptr().cast::<u8>() as usize;
            let buf_end = buf_start.checked_add(valid_bytes)?;
            let mut adapters = Vec::new();
            let mut visited = BTreeSet::new();
            let mut current = buffer.as_ptr().cast::<IpAdapterAddressesLh>();
            let mut count = 0_usize;
            let struct_size = std::mem::size_of::<IpAdapterAddressesLh>();
            let struct_align = std::mem::align_of::<IpAdapterAddressesLh>();
            while !current.is_null() && count < MAX_ADAPTERS {
                let addr = current as usize;
                let end = addr.checked_add(struct_size)?;
                if addr < buf_start || end > buf_end || !addr.is_multiple_of(struct_align) {
                    return None;
                }
                if !visited.insert(addr) {
                    return None;
                }
                // SAFETY: Alignment, cycle freedom and bounds within `[buf_start, buf_end)`
                // were verified above and `buffer` stays alive and unmodified for the loop.
                let entry = unsafe { &*current };
                if (entry.length as usize) < struct_size {
                    return None;
                }
                let name = unsafe { c_str_to_string(entry.adapter_name, buf_start, buf_end, 256) };
                let friendly_name =
                    unsafe { wide_str_to_string(entry.friendly_name, buf_start, buf_end, 256) };
                let description =
                    unsafe { wide_str_to_string(entry.description, buf_start, buf_end, 256) };
                adapters.push(AdapterInfo {
                    if_index: entry.if_index,
                    if_type: entry.if_type,
                    oper_up: entry.oper_status == IF_OPER_STATUS_UP,
                    name,
                    friendly_name,
                    description,
                });
                current = entry.next;
                count += 1;
            }
            return Some(adapters);
        }
        None
    }

    pub(super) fn replace_file(temp: &Path, target: &Path) -> io::Result<()> {
        use std::os::windows::ffi::OsStrExt;

        let temp_wide: Vec<u16> = temp
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let target_wide: Vec<u16> = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Both paths are NUL-terminated UTF-16 strings that stay alive
        // for the entire call. No backup name, exclude list or reserved pointer
        // is passed.
        let replaced = unsafe {
            ReplaceFileW(
                target_wide.as_ptr(),
                temp_wide.as_ptr(),
                ptr::null(),
                0,
                ptr::null(),
                ptr::null(),
            )
        };
        if replaced == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
                return std::fs::rename(temp, target);
            }
            return Err(error);
        }
        Ok(())
    }

    fn query_best_routes(api: IpHelperApi) -> Vec<u32> {
        let mut indices = Vec::with_capacity(ROUTE_PROBE_IPS.len());
        for ip in ROUTE_PROBE_IPS {
            // `GetBestRoute` takes `IPAddr` in network byte order.
            let dest = u32::from_ne_bytes(ip.octets());
            let mut row = MibIpForwardRow::default();
            // SAFETY: `row` is a valid writable `MibIpForwardRow`.
            let status = unsafe { (api.get_best_route)(dest, 0, &mut row) };
            if status == ERROR_SUCCESS {
                indices.push(row.dw_forward_if_index);
            }
        }
        indices
    }

    pub(super) fn probe() -> VpnProbeReport {
        let Some(api) = load_iphlpapi() else {
            return VpnProbeReport::default();
        };
        let Some(adapters) = query_adapters(api) else {
            return VpnProbeReport::default();
        };
        let routes = query_best_routes(api);
        evaluate_vpn_state(&adapters, &routes)
    }
}

/// Replaces `target` with `temp` atomically without deleting `target` first.
pub fn replace_file_atomic(
    temp: &std::path::Path,
    target: &std::path::Path,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win_probe::replace_file(temp, target)
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(temp, target)
    }
}

#[cfg(windows)]
fn probe_system() -> VpnProbeReport {
    win_probe::probe()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(
        if_index: u32,
        oper_up: bool,
        if_type: u32,
        friendly: &str,
        desc: &str,
    ) -> AdapterInfo {
        AdapterInfo {
            if_index,
            if_type,
            oper_up,
            name: String::new(),
            friendly_name: friendly.to_owned(),
            description: desc.to_owned(),
        }
    }

    #[test]
    fn classifies_clash_verge_before_wintun_and_ignores_down_or_loopback() {
        let clash = adapter(10, true, 53, "Mihomo", "Wintun Userspace Tunnel");
        assert_eq!(classify_adapter(&clash), Some(VpnKind::ClashVerge));

        let clash_verge = adapter(11, true, 53, "Clash Verge", "Meta Tunnel");
        assert_eq!(classify_adapter(&clash_verge), Some(VpnKind::ClashVerge));

        let down_vpn = adapter(12, false, 53, "WireGuard", "WireGuard Tunnel");
        assert_eq!(classify_adapter(&down_vpn), None);

        let loopback = adapter(1, true, IF_TYPE_LOOPBACK, "Loopback", "WireGuard Loopback");
        assert_eq!(classify_adapter(&loopback), None);

        let teredo = adapter(
            13,
            true,
            131,
            "Teredo",
            "Microsoft Teredo Tunneling Adapter",
        );
        assert_eq!(classify_adapter(&teredo), None);

        let unrelated_meta = adapter(14, true, 53, "MetaVPN", "Wintun Userspace Tunnel");
        assert_eq!(
            classify_adapter(&unrelated_meta),
            Some(VpnKind::FullTunnelVpn)
        );
    }

    #[test]
    fn classifies_third_party_full_tunnel_vpns() {
        for (friendly, desc) in [
            ("WireGuard Tunnel", "WireGuard Tunnel"),
            ("wg0", "Wintun Userspace Tunnel"),
            ("ProtonVPN", "ProtonVPN Tunnel"),
            ("AmneziaVPN", "AmneziaWG Tunnel"),
            ("OpenVPN TAP", "TAP-Windows Adapter V9"),
            ("Tailscale", "Tailscale Tunnel"),
            ("WAN Miniport", "WAN Miniport (IKEv2)"),
        ] {
            let a = adapter(20, true, 53, friendly, desc);
            assert_eq!(
                classify_adapter(&a),
                Some(VpnKind::FullTunnelVpn),
                "expected FullTunnelVpn for {friendly} / {desc}"
            );
        }
    }

    #[test]
    fn evaluate_vpn_state_only_auto_pauses_when_vpn_owns_route_without_clash() {
        let vpn = adapter(20, true, 53, "WireGuard", "WireGuard Tunnel");
        let clash = adapter(10, true, 53, "Mihomo", "Wintun Userspace Tunnel");
        let lan = adapter(5, true, 6, "Ethernet", "Realtek PCIe GbE");

        // VPN active and owns route -> auto-pause.
        let report = evaluate_vpn_state(&[lan.clone(), vpn.clone()], &[20, 20]);
        assert!(report.should_auto_pause());
        assert_eq!(report.vpn_adapters, vec!["WireGuard"]);

        // VPN active, LAN owns route (split tunnel) -> no auto-pause.
        let report = evaluate_vpn_state(&[lan.clone(), vpn.clone()], &[5, 5]);
        assert!(!report.should_auto_pause());

        // Clash Verge owns route alongside VPN -> no auto-pause.
        let report = evaluate_vpn_state(&[lan, vpn, clash], &[10, 20]);
        assert!(!report.should_auto_pause());
        assert!(report.best_route_via_clash);
        assert!(report.best_route_via_vpn);
    }
}
