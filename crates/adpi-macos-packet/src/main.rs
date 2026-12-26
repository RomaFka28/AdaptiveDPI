//! Tier 1 safe personal-use macOS 27 (arm64) packet backend (`utun` + `IP_HDRINCL`).
//!
//! Default mode `--dry-run` is completely unprivileged and never opens `utun`
//! or modifies routes. `--run` is explicit opt-in only.

pub mod darwin;
pub mod engine;
pub mod nat;
pub mod proxy_fake;
pub mod route_guard;

use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, ToSocketAddrs};
use std::process::{Command, ExitCode};
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

use adpi_config::schema::{parse_user_domains, MAX_CONFIG_FILE_BYTES};
use adpi_model::Ipv4Cidr;
use serde::Serialize;

const DEFAULT_STRATEGY: &str = "adaptive";

#[cfg(target_os = "macos")]
static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
extern "C" fn handle_stop_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

#[cfg(target_os = "macos")]
fn install_stop_handlers() {
    // SAFETY: `handle_stop_signal` is async-signal-safe (single relaxed atomic store).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_stop_signal as *const () as usize;
        sa.sa_flags = 0; // Do not set SA_RESTART so blocking reads unblock cleanly.
        libc::sigemptyset(&mut sa.sa_mask);
        let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

#[derive(Serialize)]
struct DryRunReport {
    mode: &'static str,
    strategy: String,
    udp_status: &'static str,
    default_interface: String,
    vpn_coexistence: &'static str,
    resolved_hosts: Vec<String>,
    accepted_cidrs: Vec<String>,
    rejected_cidrs: Vec<RejectedCidr>,
    drop_injected_rst: bool,
    utun_p2p: [&'static str; 2],
    requires_sudo_for_run: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum CliMode {
    DryRun,
    #[cfg(target_os = "macos")]
    Run,
    #[cfg(target_os = "macos")]
    ProxyFake {
        port: u16,
    },
    #[cfg(target_os = "macos")]
    CleanHosts,
}

#[derive(Debug, PartialEq, Eq)]
struct CliArgs {
    mode: CliMode,
    path: String,
    strategy: String,
    resolve_hosts: Vec<String>,
}

#[derive(Serialize)]
struct RejectedCidr {
    cidr: String,
    reason: String,
}

fn read_config_bounded(path: &str) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("read {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("read {path}: not a regular file"));
    }
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "read {path}: configuration file exceeds {MAX_CONFIG_FILE_BYTES} byte limit"
        ));
    }
    let file = fs::File::open(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut raw = String::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read {path}: {e}"))?;
    if raw.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "read {path}: configuration file exceeds {MAX_CONFIG_FILE_BYTES} byte limit"
        ));
    }
    Ok(raw)
}

fn query_route_interface(target: &str) -> String {
    let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", target])
        .output()
    else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            return rest.trim().to_owned();
        }
    }
    String::new()
}

fn active_default_interface() -> String {
    let iface = query_route_interface("default");
    if !iface.is_empty() {
        return iface;
    }
    let iface = query_route_interface("1.1.1.1");
    if !iface.is_empty() {
        return iface;
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let iface = query_route_interface("default");
    if !iface.is_empty() {
        return iface;
    }
    query_route_interface("1.1.1.1")
}

fn parse_scutil_dns_ipv4s(output: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver[") {
            if let Some((idx, addr)) = rest.split_once("] :") {
                if !idx.is_empty() && idx.chars().all(|c| c.is_ascii_digit()) {
                    if let Ok(ip) = addr.trim().parse::<Ipv4Addr>() {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
        }
    }
    out
}

fn active_dns_ipv4s() -> Result<Vec<Ipv4Addr>, String> {
    let out = Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        .map_err(|e| format!("run /usr/sbin/scutil --dns: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "/usr/sbin/scutil --dns exited with status {}",
            out.status
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_scutil_dns_ipv4s(&text))
}

fn parse_ifconfig_ipv4(output: &str) -> Option<Ipv4Addr> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(token) = rest.split_whitespace().next() {
                if let Ok(ip) = token.parse::<Ipv4Addr>() {
                    return Some(ip);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn active_interface_ipv4(iface: &str) -> Option<Ipv4Addr> {
    let out = Command::new("/sbin/ifconfig").arg(iface).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ifconfig_ipv4(&text)
}

fn build_strategy(name: &str) -> Result<adpi_strategies::Strategy, String> {
    engine::Tier1Adaptive::build_strategy(name).ok_or_else(|| {
        format!(
            "unknown strategy '{name}': expected adaptive, direct, tls_record_split, fake_tls, fake_tls_sni, fake_tls_seq0, fake_tls_ttl5, fake_tls_ttl64, fake_tls_md5, or fake_tls_autottl"
        )
    })
}

fn validate_strategy_name(name: &str) -> Result<(), String> {
    if name == "adaptive" || engine::Tier1Adaptive::build_strategy(name).is_some() {
        Ok(())
    } else {
        Err(format!(
            "unknown strategy '{name}': expected adaptive, direct, tls_record_split, fake_tls, fake_tls_sni, fake_tls_seq0, fake_tls_ttl5, fake_tls_ttl64, fake_tls_md5, or fake_tls_autottl"
        ))
    }
}

fn parse_host_list(raw: &str) -> Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        return Err("empty --resolve-hosts value".into());
    }
    let mut hosts = Vec::new();
    for part in raw.split(',') {
        let host = part.trim();
        if host.is_empty() {
            return Err("empty hostname in --resolve-hosts".into());
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            || host.starts_with('.')
            || host.ends_with('.')
            || host.starts_with('-')
            || host.ends_with('-')
            || host.contains("..")
        {
            return Err(format!("invalid hostname '{host}' in --resolve-hosts"));
        }
        let lower = host.to_ascii_lowercase();
        if !hosts.contains(&lower) {
            hosts.push(lower);
        }
    }
    Ok(hosts)
}

fn resolve_hosts_to_cidrs(hosts: &[String], dns_ips: &[Ipv4Addr]) -> Result<Vec<Ipv4Cidr>, String> {
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    let mut cidrs = Vec::new();
    for host in hosts {
        let addrs = format!("{host}:443")
            .to_socket_addrs()
            .map_err(|e| format!("resolve {host}: {e}"))?;
        let mut found_v4 = false;
        for addr in addrs {
            if let std::net::SocketAddr::V4(v4) = addr {
                found_v4 = true;
                let cidr = Ipv4Cidr::parse(&format!("{}/32", v4.ip()))
                    .map_err(|e| format!("invalid /32 for {host}: {e}"))?;
                if !cidrs.contains(&cidr) {
                    cidrs.push(cidr);
                }
            }
        }
        if !found_v4 {
            return Err(format!("resolve {host}: no IPv4 addresses returned"));
        }
    }
    route_guard::validate_route_set(&cidrs, dns_ips)
}

fn parse_cli_args(args: &[String]) -> Result<CliArgs, String> {
    let usage = "usage: adpi-macos-packet --dry-run <domains.toml> [--strategy <adaptive|direct|tls_record_split|fake_tls|fake_tls_sni|fake_tls_seq0|fake_tls_ttl5|fake_tls_ttl64|fake_tls_md5|fake_tls_autottl>] [--resolve-hosts host1,host2,...] | --run <domains.toml> [--strategy <adaptive|direct|tls_record_split|fake_tls|fake_tls_sni|fake_tls_seq0|fake_tls_ttl5|fake_tls_ttl64|fake_tls_md5|fake_tls_autottl>] [--resolve-hosts host1,host2,...] | --proxy-fake <port> [--strategy <adaptive|direct|tls_record_split|fake_tls|fake_tls_sni|fake_tls_seq0|fake_tls_ttl5|fake_tls_ttl64|fake_tls_md5|fake_tls_autottl>] | --clean-hosts";
    let mut mode: Option<CliMode> = None;
    let mut path: Option<String> = None;
    let mut strategy: String = DEFAULT_STRATEGY.to_owned();
    let mut resolve_hosts: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => {
                if mode.is_some() || i + 1 >= args.len() {
                    return Err(usage.into());
                }
                mode = Some(CliMode::DryRun);
                path = Some(args[i + 1].clone());
                i += 2;
            }
            #[cfg(target_os = "macos")]
            "--run" => {
                if mode.is_some() || i + 1 >= args.len() {
                    return Err(usage.into());
                }
                mode = Some(CliMode::Run);
                path = Some(args[i + 1].clone());
                i += 2;
            }
            #[cfg(target_os = "macos")]
            "--proxy-fake" => {
                if mode.is_some() || i + 1 >= args.len() {
                    return Err(usage.into());
                }
                let port: u16 =
                    args[i + 1]
                        .parse()
                        .ok()
                        .filter(|&p| p >= 1024)
                        .ok_or_else(|| {
                            format!(
                                "invalid --proxy-fake port '{}': expected 1024..=65535",
                                args[i + 1]
                            )
                        })?;
                mode = Some(CliMode::ProxyFake { port });
                path = Some(String::new());
                i += 2;
            }
            #[cfg(target_os = "macos")]
            "--clean-hosts" => {
                if mode.is_some() {
                    return Err(usage.into());
                }
                mode = Some(CliMode::CleanHosts);
                path = Some(String::new());
                i += 1;
            }
            "--strategy" => {
                if i + 1 >= args.len() {
                    return Err(usage.into());
                }
                strategy = args[i + 1].clone();
                i += 2;
            }
            "--resolve-hosts" => {
                if i + 1 >= args.len() {
                    return Err(usage.into());
                }
                for host in parse_host_list(&args[i + 1])? {
                    if !resolve_hosts.contains(&host) {
                        resolve_hosts.push(host);
                    }
                }
                i += 2;
            }
            _ => return Err(usage.into()),
        }
    }

    let (Some(mode), Some(path)) = (mode, path) else {
        return Err(usage.into());
    };
    validate_strategy_name(&strategy)?;
    Ok(CliArgs {
        mode,
        path,
        strategy,
        resolve_hosts,
    })
}

fn run_dry(path: &str, strategy_name: &str, resolve_hosts: &[String]) -> Result<(), String> {
    validate_strategy_name(strategy_name)?;
    let raw = read_config_bounded(path)?;
    let parsed = parse_user_domains(&raw).map_err(|e| format!("parse {path}: {e}"))?;
    let default_if = active_default_interface();
    let dns_ips = active_dns_ipv4s()?;
    let vpn_status = match route_guard::check_vpn_coexistence(&default_if) {
        Ok(()) => "clear",
        Err(_) => "blocked_vpn_active",
    };

    let resolved_cidrs = resolve_hosts_to_cidrs(resolve_hosts, &dns_ips)?;

    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for rule in parsed.rules {
        if !rule.pattern.contains('/') {
            continue;
        }
        let Ok(cidr) = Ipv4Cidr::parse(&rule.pattern) else {
            continue;
        };
        match route_guard::validate_scoped_cidr(cidr, &dns_ips) {
            Ok(()) => {
                let s = cidr.to_string();
                if !accepted.contains(&s) {
                    accepted.push(s);
                }
            }
            Err(reason) => rejected.push(RejectedCidr {
                cidr: cidr.to_string(),
                reason,
            }),
        }
    }
    for cidr in resolved_cidrs {
        let s = cidr.to_string();
        if !accepted.contains(&s) {
            accepted.push(s);
        }
    }

    let report = DryRunReport {
        mode: "dry_run",
        strategy: strategy_name.to_owned(),
        udp_status: engine::UDP_STATUS,
        default_interface: default_if,
        vpn_coexistence: vpn_status,
        resolved_hosts: resolve_hosts.to_vec(),
        accepted_cidrs: accepted,
        rejected_cidrs: rejected,
        drop_injected_rst: engine::DROP_INJECTED_RST,
        utun_p2p: [route_guard::UTUN_LOCAL_IP, route_guard::UTUN_PEER_IP],
        requires_sudo_for_run: true,
    };
    let json = serde_json::to_string(&report).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(())
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct Tier1Stats {
    utun_rx: AtomicU64,
    raw_tx: AtomicU64,
    raw_err: AtomicU64,
    bpf_rx: AtomicU64,
    bpf_matched: AtomicU64,
    utun_tx: AtomicU64,
    utun_err: AtomicU64,
    tcp_syn_ack: AtomicU64,
    tcp_rst: AtomicU64,
    logged_raw_err: AtomicBool,
    logged_utun_err: AtomicBool,
    logged_bpf_err: AtomicBool,
}

#[cfg(target_os = "macos")]
#[derive(Serialize)]
struct Tier1IoErrorEvent {
    event: &'static str,
    op: &'static str,
    errno: Option<i32>,
    msg: String,
}

#[cfg(target_os = "macos")]
impl Tier1Stats {
    fn snapshot_json(&self) -> String {
        format!(
            "{{\"event\":\"tier1_stats\",\"utun_rx\":{},\"raw_tx\":{},\"raw_err\":{},\"bpf_rx\":{},\"bpf_matched\":{},\"utun_tx\":{},\"utun_err\":{},\"tcp_syn_ack\":{},\"tcp_rst\":{}}}",
            self.utun_rx.load(Ordering::Relaxed),
            self.raw_tx.load(Ordering::Relaxed),
            self.raw_err.load(Ordering::Relaxed),
            self.bpf_rx.load(Ordering::Relaxed),
            self.bpf_matched.load(Ordering::Relaxed),
            self.utun_tx.load(Ordering::Relaxed),
            self.utun_err.load(Ordering::Relaxed),
            self.tcp_syn_ack.load(Ordering::Relaxed),
            self.tcp_rst.load(Ordering::Relaxed),
        )
    }

    fn log_io_error_once(flag: &AtomicBool, op: &'static str, err: &std::io::Error) {
        if !flag.swap(true, Ordering::Relaxed) {
            let ev = Tier1IoErrorEvent {
                event: "tier1_io_error",
                op,
                errno: err.raw_os_error(),
                msg: err.to_string(),
            };
            if let Ok(line) = serde_json::to_string(&ev) {
                eprintln!("{line}");
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn run_live(path: &str, strategy_name: &str, resolve_hosts: &[String]) -> Result<(), String> {
    validate_strategy_name(strategy_name)?;
    let fixed_strategy = if strategy_name == "adaptive" {
        None
    } else {
        Some(build_strategy(strategy_name)?)
    };
    let fixed_strategy_name: &'static str = match strategy_name {
        "direct" => "direct",
        "tls_record_split" => "tls_record_split",
        "fake_tls" => "fake_tls",
        "fake_tls_sni" => "fake_tls_sni",
        "fake_tls_seq0" => "fake_tls_seq0",
        "fake_tls_ttl5" => "fake_tls_ttl5",
        "fake_tls_ttl64" => "fake_tls_ttl64",
        "fake_tls_md5" => "fake_tls_md5",
        "fake_tls_autottl" => "fake_tls_autottl",
        _ => "direct",
    };
    let raw = read_config_bounded(path)?;
    let parsed = parse_user_domains(&raw).map_err(|e| format!("parse {path}: {e}"))?;
    let default_if = active_default_interface();
    route_guard::check_vpn_coexistence(&default_if)?;
    let egress_ip = active_interface_ipv4(&default_if)
        .ok_or_else(|| format!("cannot resolve active IPv4 address for {default_if}"))?;
    let dns_ips = active_dns_ipv4s()?;

    let mut raw_cidrs = Vec::new();
    for rule in parsed.rules {
        if rule.pattern.contains('/') {
            if let Ok(cidr) = Ipv4Cidr::parse(&rule.pattern) {
                if !raw_cidrs.contains(&cidr) {
                    raw_cidrs.push(cidr);
                }
            }
        }
    }
    for cidr in resolve_hosts_to_cidrs(resolve_hosts, &dns_ips)? {
        if !raw_cidrs.contains(&cidr) {
            raw_cidrs.push(cidr);
        }
    }
    let cidrs = route_guard::validate_route_set(&raw_cidrs, &dns_ips)?;
    if cidrs.is_empty() {
        return Err(
            "no safe scoped IPv4 CIDRs found in config or --resolve-hosts; refusing to start"
                .into(),
        );
    }

    let egress_idx = darwin::sys::if_nametoindex(&default_if);
    if egress_idx == 0 {
        return Err(format!("cannot resolve ifindex for {default_if}"));
    }

    let utun_local_ip: Ipv4Addr = route_guard::UTUN_LOCAL_IP
        .parse()
        .map_err(|e| format!("invalid utun local ip: {e}"))?;

    // 1. Open ephemeral utunX (XNU auto-destroys interface + routes on fd close/SIGKILL).
    let utun = Arc::new(darwin::sys::UtunDevice::open().map_err(|e| format!("open utun: {e}"))?);
    let ifname = utun.ifname().to_owned();

    // 2. Configure P2P address FIRST, then add strictly scoped -interface utunX routes.
    let up = Command::new("/sbin/ifconfig")
        .args([
            &ifname,
            "inet",
            route_guard::UTUN_LOCAL_IP,
            route_guard::UTUN_PEER_IP,
            "up",
        ])
        .status()
        .map_err(|e| format!("ifconfig {ifname}: {e}"))?;
    if !up.success() {
        return Err(format!("ifconfig {ifname} failed"));
    }
    for cidr in &cidrs {
        let st = Command::new("/sbin/route")
            .args([
                "-n",
                "add",
                "-net",
                &cidr.to_string(),
                "-interface",
                &ifname,
            ])
            .status()
            .map_err(|e| format!("route add {cidr}: {e}"))?;
        if !st.success() {
            return Err(format!("route add {cidr} failed"));
        }
    }

    // 3. Open raw IPv4 injector AND inbound BPF reader on physical egress interface.
    let injector = darwin::sys::RawInjector::open(egress_idx)
        .map_err(|e| format!("open raw injector: {e}"))?;
    let bpf = darwin::sys::BpfReader::open(&default_if)
        .map_err(|e| format!("open bpf on {default_if}: {e}"))?;

    // 4. Irreversibly drop root privileges BEFORE reading the first packet.
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v != 0)
        .unwrap_or(65534);
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v != 0)
        .unwrap_or(65534);
    darwin::sys::drop_privileges(uid, gid).map_err(|e| format!("drop privileges: {e}"))?;

    STOP.store(false, Ordering::Relaxed);
    install_stop_handlers();

    eprintln!(
        "{{\"event\":\"tier1_started\",\"utun\":\"{ifname}\",\"egress\":\"{default_if}\",\"egress_ip\":\"{egress_ip}\",\"strategy\":\"{strategy_name}\",\"udp_status\":\"{}\",\"routes\":{},\"dropped_to_uid\":{uid}}}",
        engine::UDP_STATUS,
        cidrs.len()
    );

    let start = Instant::now();
    let nat_table = Arc::new(Mutex::new(nat::NatTable::new()));
    let adaptive = Arc::new(Mutex::new(engine::Tier1Adaptive::new()));
    let stats = Arc::new(Tier1Stats::default());

    // Lightweight stats reporter thread: logs tier1_stats every 2s when traffic changes.
    let reporter_stats = Arc::clone(&stats);
    let reporter_handle = std::thread::Builder::new()
        .name("adpi-stats".into())
        .spawn(move || {
            let mut last_utun_rx = 0u64;
            let mut last_bpf_matched = 0u64;
            let mut ticks = 0u32;
            while !STOP.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                ticks += 1;
                if ticks >= 10 {
                    ticks = 0;
                    let cur_rx = reporter_stats.utun_rx.load(Ordering::Relaxed);
                    let cur_matched = reporter_stats.bpf_matched.load(Ordering::Relaxed);
                    if cur_rx != last_utun_rx || cur_matched != last_bpf_matched {
                        last_utun_rx = cur_rx;
                        last_bpf_matched = cur_matched;
                        eprintln!("{}", reporter_stats.snapshot_json());
                    }
                }
            }
        })
        .map_err(|e| format!("spawn stats thread: {e}"))?;

    // Inbound BPF thread: match replies against NatTable, DNAT to utun local IP, write to utun.
    let bpf_nat = Arc::clone(&nat_table);
    let bpf_adaptive = Arc::clone(&adaptive);
    let bpf_stats = Arc::clone(&stats);
    let bpf_utun = Arc::clone(&utun);
    let bpf_handle = std::thread::Builder::new()
        .name("adpi-bpf-inbound".into())
        .spawn(move || {
            let dlt = bpf.dlt();
            let mut bpf_buf = vec![0u8; bpf.buf_len()];
            while !STOP.load(Ordering::Relaxed) {
                match bpf.read_raw(&mut bpf_buf) {
                    Ok(n) => {
                        let now = start.elapsed();
                        for ip_pkt in darwin::parse_bpf_ipv4_packets(&bpf_buf[..n], dlt) {
                            bpf_stats.bpf_rx.fetch_add(1, Ordering::Relaxed);
                            let matched = bpf_nat.lock().ok().and_then(|mut table| {
                                table.matches_inbound_with_strategy(ip_pkt, now)
                            });
                            if let Some((strategy, remote_ip, tcp_flags)) = matched {
                                bpf_stats.bpf_matched.fetch_add(1, Ordering::Relaxed);
                                if ip_pkt.len() >= adpi_packet::IPV4_MIN_HEADER_LEN
                                    && ip_pkt[9] == adpi_packet::ip::IPPROTO_TCP
                                {
                                    let is_rst = (tcp_flags & 0x04) != 0;
                                    let is_syn_ack = (tcp_flags & 0x12) == 0x12;
                                    let ihl = usize::from(ip_pkt[0] & 0x0f) * 4;
                                    let total_len =
                                        usize::from(u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]));
                                    let has_payload = if ihl >= adpi_packet::IPV4_MIN_HEADER_LEN
                                        && ip_pkt.len() >= ihl + 13
                                        && total_len <= ip_pkt.len()
                                    {
                                        let tcp_hdr_len = usize::from((ip_pkt[ihl + 12] >> 4) * 4);
                                        total_len > ihl.saturating_add(tcp_hdr_len)
                                    } else {
                                        false
                                    };
                                    if is_syn_ack {
                                        bpf_stats.tcp_syn_ack.fetch_add(1, Ordering::Relaxed);
                                        if let Ok(mut adapt) = bpf_adaptive.lock() {
                                            adapt.record_outcome(remote_ip, strategy, true, now);
                                        }
                                    } else if has_payload {
                                        if let Ok(mut adapt) = bpf_adaptive.lock() {
                                            adapt.record_outcome(remote_ip, strategy, true, now);
                                        }
                                    }
                                    if is_rst {
                                        bpf_stats.tcp_rst.fetch_add(1, Ordering::Relaxed);
                                        if let Ok(mut adapt) = bpf_adaptive.lock() {
                                            adapt.record_outcome(remote_ip, strategy, false, now);
                                        }
                                    }
                                }
                                if let Some(rewritten) =
                                    nat::rewrite_dst_ipv4(ip_pkt, utun_local_ip)
                                {
                                    match bpf_utun.write_ipv4(&rewritten) {
                                        Ok(_) => {
                                            bpf_stats.utun_tx.fetch_add(1, Ordering::Relaxed);
                                        }
                                        Err(err) => {
                                            bpf_stats.utun_err.fetch_add(1, Ordering::Relaxed);
                                            Tier1Stats::log_io_error_once(
                                                &bpf_stats.logged_utun_err,
                                                "utun_tx",
                                                &err,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        Tier1Stats::log_io_error_once(&bpf_stats.logged_bpf_err, "bpf_rx", &err);
                        break;
                    }
                }
            }
        })
        .map_err(|e| format!("spawn bpf thread: {e}"))?;

    // Outbound utun loop: track in NatTable, SNAT to egress IP + apply strategy, send raw.
    let mut buf = [0u8; 2048];
    while !STOP.load(Ordering::Relaxed) {
        match utun.read_frame(&mut buf) {
            Ok(n) => {
                if let Some(ip_pkt) = darwin::decode_utun_ipv4(&buf[..n]) {
                    stats.utun_rx.fetch_add(1, Ordering::Relaxed);
                    let now = start.elapsed();
                    let dst_hint = engine::ipv4_dst(ip_pkt);
                    let (chosen_name, chosen) = if let Some(ref s) = fixed_strategy {
                        (fixed_strategy_name, s.clone())
                    } else if let Some(dst) = dst_hint {
                        let name = adaptive
                            .lock()
                            .map(|mut adapt| adapt.select_tcp_strategy(dst, now))
                            .unwrap_or("direct");
                        let strat = engine::Tier1Adaptive::build_strategy(name)
                            .unwrap_or_else(adpi_strategies::Strategy::direct);
                        (name, strat)
                    } else {
                        ("direct", adpi_strategies::Strategy::direct())
                    };
                    if let Ok(mut table) = nat_table.lock() {
                        let _ = table.track_outbound_with_strategy(ip_pkt, chosen_name, now);
                    }
                    let (plan, dst_opt) =
                        engine::transform_outbound_ipv4(ip_pkt, Some(egress_ip), &chosen);
                    if let Some(dst) = dst_opt {
                        for out in plan.fake_packets.iter().chain(plan.outputs.iter()) {
                            match injector.send_ipv4(&out.bytes, dst) {
                                Ok(_) => {
                                    stats.raw_tx.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(err) => {
                                    stats.raw_err.fetch_add(1, Ordering::Relaxed);
                                    Tier1Stats::log_io_error_once(
                                        &stats.logged_raw_err,
                                        "raw_tx",
                                        &err,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    STOP.store(true, Ordering::Relaxed);
    let _ = reporter_handle.join();
    drop(bpf_handle);
    eprintln!("{}", stats.snapshot_json());
    Ok(())
}

#[cfg(target_os = "macos")]
fn filter_safe_ipv4s(ips: &[Ipv4Addr], dns_ips: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut safe_ips = Vec::new();
    for &ip in ips {
        if !safe_ips.contains(&ip) {
            if let Ok(cidr) = Ipv4Cidr::parse(&format!("{ip}/32")) {
                if route_guard::validate_scoped_cidr(cidr, dns_ips).is_ok() {
                    safe_ips.push(ip);
                }
            }
        }
    }
    safe_ips
}

#[cfg(target_os = "macos")]
fn flush_dns_cache() {
    let _ = std::process::Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .status();
    let _ = std::process::Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .status();
}

#[cfg(target_os = "macos")]
fn write_hosts_atomic(content: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let tmp_path = format!("/etc/.hosts.adpi.tmp.{}", std::process::id());
    let write_res = (|| -> Result<(), String> {
        let mut file =
            std::fs::File::create(&tmp_path).map_err(|e| format!("create {tmp_path}: {e}"))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod {tmp_path}: {e}"))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write {tmp_path}: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync {tmp_path}: {e}"))?;
        drop(file);
        std::fs::rename(&tmp_path, "/etc/hosts")
            .map_err(|e| format!("rename {tmp_path} -> /etc/hosts: {e}"))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(target_os = "macos")]
fn apply_hosts_pins(dns_ips: &[Ipv4Addr]) -> usize {
    let mut entries: Vec<(Ipv4Addr, &'static str)> = Vec::new();
    for host in proxy_fake::DEFAULT_HOSTS_PIN_DOMAINS {
        let raw = proxy_fake::query_doh_ipv4s(host);
        let safe = filter_safe_ipv4s(&raw, dns_ips);
        if let Some(&ip) = safe.first() {
            entries.push((ip, host));
        }
    }
    if entries.is_empty() {
        return 0;
    }
    let Ok(existing) = std::fs::read_to_string("/etc/hosts") else {
        return 0;
    };
    let Ok(updated) = proxy_fake::upsert_hosts_pin_block(&existing, &entries) else {
        return 0;
    };
    if write_hosts_atomic(&updated).is_err() {
        return 0;
    }
    flush_dns_cache();
    entries.len()
}

#[cfg(target_os = "macos")]
fn clean_hosts_pins() -> Result<(), String> {
    let existing =
        std::fs::read_to_string("/etc/hosts").map_err(|e| format!("read /etc/hosts: {e}"))?;
    let stripped = proxy_fake::strip_hosts_pin_block(&existing).map_err(str::to_owned)?;
    if stripped != existing {
        write_hosts_atomic(&stripped)?;
        flush_dns_cache();
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_proxy_fake(port: u16, strategy_name: &str) -> Result<(), String> {
    use std::io::Write;
    use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    const MAX_CONCURRENT_CONNS: usize = 128;
    const MAX_RETRY_BUDGET: Duration = Duration::from_secs(8);

    type DohLocks = Arc<Mutex<std::collections::HashMap<String, Arc<Mutex<()>>>>>;

    struct ConnGuard(Arc<AtomicUsize>);
    impl Drop for ConnGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    validate_strategy_name(strategy_name)?;
    let fixed_strategy = if strategy_name == "adaptive" {
        None
    } else {
        Some(build_strategy(strategy_name)?)
    };
    let fixed_strategy_name: &'static str = match strategy_name {
        "direct" => "direct",
        "tls_record_split" => "tls_record_split",
        "fake_tls" => "fake_tls",
        "fake_tls_sni" => "fake_tls_sni",
        "fake_tls_seq0" => "fake_tls_seq0",
        "fake_tls_ttl5" => "fake_tls_ttl5",
        "fake_tls_ttl64" => "fake_tls_ttl64",
        "fake_tls_md5" => "fake_tls_md5",
        "fake_tls_autottl" => "fake_tls_autottl",
        _ => "direct",
    };

    let default_if = active_default_interface();
    route_guard::check_vpn_coexistence(&default_if)?;
    let egress_ip = active_interface_ipv4(&default_if)
        .ok_or_else(|| format!("cannot resolve active IPv4 address for {default_if}"))?;
    let dns_ips = active_dns_ipv4s()?;
    let egress_idx = darwin::sys::if_nametoindex(&default_if);
    if egress_idx == 0 {
        return Err(format!("cannot resolve ifindex for {default_if}"));
    }

    let injector = Arc::new(
        darwin::sys::RawInjector::open(egress_idx)
            .map_err(|e| format!("open raw injector: {e}"))?,
    );
    let bpf = darwin::sys::BpfReader::open_with_options(&default_if, true)
        .map_err(|e| format!("open bpf on {default_if}: {e}"))?;

    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;

    let hosts_pinned = apply_hosts_pins(&dns_ips);

    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v != 0)
        .unwrap_or(65534);
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v != 0)
        .unwrap_or(65534);
    darwin::sys::drop_privileges(uid, gid).map_err(|e| format!("drop privileges: {e}"))?;

    STOP.store(false, Ordering::Relaxed);
    install_stop_handlers();

    let learned_path: Option<std::path::PathBuf> = std::env::var_os("HOME").map(|h| {
        std::path::PathBuf::from(h)
            .join("Library/Application Support/AdaptiveDPI/tier1-learned.json")
    });
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut adaptive_state =
        engine::Tier1HostAdaptive::with_subnet(engine::subnet_key_v4(egress_ip));
    let learned_loaded = learned_path
        .as_deref()
        .map(|p| adaptive_state.load_from_file(p, now_unix))
        .unwrap_or(0);

    eprintln!(
        "{{\"event\":\"tier1_proxy_fake_started\",\"listen\":\"127.0.0.1:{port}\",\"egress\":\"{default_if}\",\"egress_ip\":\"{egress_ip}\",\"strategy\":\"{strategy_name}\",\"udp_voice\":\"passive_bpf_voice_fake_enabled\",\"dropped_to_uid\":{uid},\"learned_loaded\":{learned_loaded},\"hosts_pinned\":{hosts_pinned}}}"
    );

    let synack = Arc::new((Mutex::new(proxy_fake::SynAckTable::new()), Condvar::new()));
    let voice_tracker = Arc::new(Mutex::new(engine::VoiceFakeTracker::new()));
    let adaptive = Arc::new(Mutex::new(adaptive_state));
    let learned_path = Arc::new(learned_path);
    let last_save = Arc::new(Mutex::new(Instant::now()));
    let ip_health = Arc::new(Mutex::new(engine::IpHealthTable::new()));
    let dns_cache = Arc::new(Mutex::new(engine::DnsCache::new()));
    let doh_locks: DohLocks = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let active_conns = Arc::new(AtomicUsize::new(0));
    let dns_ips = Arc::new(dns_ips);
    let egress_ip_atomic = Arc::new(AtomicU32::new(u32::from(egress_ip)));
    let start = Instant::now();

    fn probe_local_egress_ipv4() -> Option<Ipv4Addr> {
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        sock.connect("1.1.1.1:80").ok()?;
        match sock.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
            _ => None,
        }
    }

    fn maybe_save_learned(
        adaptive: &Mutex<engine::Tier1HostAdaptive>,
        learned_path: &Option<std::path::PathBuf>,
        last_save: &Mutex<Instant>,
        force: bool,
    ) {
        let Some(path) = learned_path.as_deref() else {
            return;
        };
        if !force {
            let Ok(mut last) = last_save.lock() else {
                return;
            };
            if last.elapsed() < Duration::from_secs(2) {
                return;
            }
            *last = Instant::now();
        }
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Ok(adapt) = adaptive.lock() {
            let _ = adapt.save_to_file(path, now_unix);
        }
    }

    struct FirstAttempt {
        first_chunk: Option<Vec<u8>>,
        synack_hit: bool,
        synack_ttl: u8,
        fake_ttl: u8,
        fake_tx: u64,
        raw_err: u64,
    }

    fn resolve_safe_ipv4s(
        host: &str,
        dst_port: u16,
        dns_ips: &[Ipv4Addr],
    ) -> Result<Vec<Ipv4Addr>, ()> {
        let addrs = (host, dst_port).to_socket_addrs().map_err(|_| ())?;
        let mut raw_ips = Vec::new();
        for addr in addrs {
            if let SocketAddr::V4(v4) = addr {
                raw_ips.push(*v4.ip());
            }
        }
        Ok(filter_safe_ipv4s(&raw_ips, dns_ips))
    }

    fn discover_alternate_safe_ipv4s(
        host: &str,
        dns_ips: &[Ipv4Addr],
        ip_health: &Mutex<engine::IpHealthTable>,
    ) -> Vec<Ipv4Addr> {
        let alt_raw = proxy_fake::query_alternate_ipv4s(host);
        let alt_safe = filter_safe_ipv4s(&alt_raw, dns_ips);
        if !alt_safe.is_empty() {
            if let Ok(mut h) = ip_health.lock() {
                for &ip in &alt_safe {
                    h.remember_host_ip(host, ip);
                }
            }
        }
        alt_safe
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_ranked_candidates(
        host: &str,
        dst_port: u16,
        hinted_ip: Option<Ipv4Addr>,
        dns_ips: &[Ipv4Addr],
        dns_cache: &Mutex<engine::DnsCache>,
        doh_locks: &DohLocks,
        ip_health: &Mutex<engine::IpHealthTable>,
        now: Duration,
    ) -> Result<Vec<Ipv4Addr>, ()> {
        let mut cached = dns_cache.lock().ok().and_then(|c| c.get(host, now));
        let mut priority_ips = Vec::new();
        let mut queried_alt = false;
        if let Some(ip) = hinted_ip {
            if !filter_safe_ipv4s(&[ip], dns_ips).is_empty() {
                priority_ips.push(ip);
            }
        } else if proxy_fake::is_dns_pinned_host(host) {
            queried_alt = true;
            let pinned_ips = match cached.clone() {
                Some(ips) if !ips.is_empty() => ips,
                _ => {
                    let host_lock = doh_locks.lock().ok().map(|mut map| {
                        Arc::clone(
                            map.entry(host.to_ascii_lowercase())
                                .or_insert_with(|| Arc::new(Mutex::new(()))),
                        )
                    });
                    let _singleflight = host_lock.as_ref().and_then(|l| l.lock().ok());
                    let rechecked = dns_cache
                        .lock()
                        .ok()
                        .and_then(|c| c.get(host, now))
                        .filter(|ips| !ips.is_empty());
                    if let Some(ips) = rechecked {
                        cached = Some(ips.clone());
                        ips
                    } else {
                        let doh_raw = proxy_fake::query_doh_ipv4s(host);
                        let mut clean = filter_safe_ipv4s(&doh_raw, dns_ips);
                        if clean.is_empty() {
                            clean = discover_alternate_safe_ipv4s(host, dns_ips, ip_health);
                        }
                        if !clean.is_empty() {
                            if let Ok(mut h) = ip_health.lock() {
                                for &ip in &clean {
                                    h.remember_host_ip(host, ip);
                                }
                            }
                            if let Ok(mut cache) = dns_cache.lock() {
                                cache.insert_with_ttl(
                                    host,
                                    clean.clone(),
                                    engine::PINNED_DNS_CACHE_TTL,
                                    now,
                                );
                            }
                            cached = Some(clean.clone());
                        }
                        clean
                    }
                }
            };
            for ip in pinned_ips {
                if !priority_ips.contains(&ip) {
                    priority_ips.push(ip);
                }
            }
        }

        let safe_ips = match cached {
            Some(ips) => ips,
            None => match resolve_safe_ipv4s(host, dst_port, dns_ips) {
                Ok(resolved) => {
                    if !resolved.is_empty() {
                        if let Ok(mut cache) = dns_cache.lock() {
                            cache.insert(host, resolved.clone(), now);
                        }
                    }
                    resolved
                }
                Err(()) => {
                    if !priority_ips.is_empty() {
                        return Ok(priority_ips);
                    }
                    return Err(());
                }
            },
        };
        let mut candidate_ips = ip_health
            .lock()
            .map(|h| h.merge_and_rank(host, &safe_ips, now))
            .unwrap_or_else(|_| safe_ips.clone());
        let all_degraded = !candidate_ips.is_empty()
            && ip_health
                .lock()
                .map(|h| candidate_ips.iter().all(|&ip| h.is_degraded(ip, now)))
                .unwrap_or(false);
        if !queried_alt && (candidate_ips.is_empty() || all_degraded) {
            let alt_safe = discover_alternate_safe_ipv4s(host, dns_ips, ip_health);
            if !alt_safe.is_empty() {
                candidate_ips = ip_health
                    .lock()
                    .map(|h| h.merge_and_rank(host, &safe_ips, now))
                    .unwrap_or_else(|_| {
                        let mut merged = safe_ips;
                        for ip in alt_safe {
                            if !merged.contains(&ip) {
                                merged.push(ip);
                            }
                        }
                        merged
                    });
            }
        }
        if !priority_ips.is_empty() {
            let mut merged = priority_ips;
            for ip in candidate_ips {
                if !merged.contains(&ip) {
                    merged.push(ip);
                }
            }
            return Ok(merged);
        }
        Ok(candidate_ips)
    }

    fn connect_first_reachable(
        host: &str,
        candidate_ips: &[Ipv4Addr],
        dst_port: u16,
        timeout: Duration,
        dns_cache: &Mutex<engine::DnsCache>,
        ip_health: &Mutex<engine::IpHealthTable>,
        now: Duration,
    ) -> Option<(Ipv4Addr, TcpStream, Vec<Ipv4Addr>)> {
        let mut any_failed = false;
        let res = engine::connect_first_reachable_with(candidate_ips, ip_health, now, |ip| {
            let r = TcpStream::connect_timeout(&SocketAddr::from((ip, dst_port)), timeout);
            if r.is_err() {
                any_failed = true;
            }
            r
        });
        if any_failed {
            if let Ok(mut cache) = dns_cache.lock() {
                cache.invalidate(host);
            }
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn send_first_and_wait(
        remote: &mut TcpStream,
        egress_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        dst_port: u16,
        first: &[u8],
        is_tls: bool,
        chosen_name: &str,
        chosen_strategy: &adpi_strategies::Strategy,
        first_byte_timeout: Duration,
        conn_injector: &darwin::sys::RawInjector,
        conn_synack: &(Mutex<proxy_fake::SynAckTable>, Condvar),
        start: Instant,
    ) -> FirstAttempt {
        let mut attempt = FirstAttempt {
            first_chunk: None,
            synack_hit: false,
            synack_ttl: 0,
            fake_ttl: engine::DEFAULT_FAKE_TTL,
            fake_tx: 0,
            raw_err: 0,
        };

        let _ = remote.set_nodelay(true);
        let _ = remote.set_write_timeout(Some(Duration::from_secs(5)));
        let local_port = remote.local_addr().map(|a| a.port()).unwrap_or(0);

        if is_tls && chosen_name != "direct" && local_port != 0 {
            let key = proxy_fake::SynAckKey {
                local_port,
                remote_ip,
                remote_port: dst_port,
            };
            let deadline = Instant::now() + Duration::from_millis(20);
            let seq_info = {
                let mut guard = match conn_synack.0.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let mut found = guard.take(key, start.elapsed());
                while found.is_none() {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (new_guard, wait_res) = match conn_synack.1.wait_timeout(guard, rem) {
                        Ok(pair) => pair,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    guard = new_guard;
                    found = guard.take(key, start.elapsed());
                    if wait_res.timed_out() {
                        break;
                    }
                }
                found
            };

            if let Some(seq_info) = seq_info {
                attempt.synack_hit = true;
                attempt.synack_ttl = seq_info.synack_ttl;
                let mut fakes = match chosen_name {
                    "fake_tls_sni" => {
                        attempt.fake_ttl = engine::DEFAULT_FAKE_TTL;
                        engine::build_fake_tls_packets(
                            egress_ip,
                            remote_ip,
                            local_port,
                            dst_port,
                            seq_info.our_seq,
                            seq_info.their_ack,
                            first,
                            chosen_strategy,
                            None,
                        )
                    }
                    "fake_tls_ttl64" | "fake_tls_md5" | "fake_tls" => {
                        attempt.fake_ttl = 64;
                        engine::build_fake_tls_packets(
                            egress_ip,
                            remote_ip,
                            local_port,
                            dst_port,
                            seq_info.our_seq,
                            seq_info.their_ack,
                            first,
                            chosen_strategy,
                            None,
                        )
                    }
                    "fake_tls_autottl" => {
                        let effective_ttl =
                            proxy_fake::compute_auto_ttl(seq_info.synack_ttl, 1, 8, 12);
                        attempt.fake_ttl = effective_ttl;
                        let strat =
                            engine::Tier1Adaptive::build_fake_tls_sni_with_ttl(effective_ttl)
                                .unwrap_or_else(|| chosen_strategy.clone());
                        engine::build_fake_tls_packets(
                            egress_ip,
                            remote_ip,
                            local_port,
                            dst_port,
                            seq_info.our_seq,
                            seq_info.their_ack,
                            first,
                            &strat,
                            None,
                        )
                    }
                    "fake_tls_ttl5" => {
                        attempt.fake_ttl = 5;
                        let strat = engine::Tier1Adaptive::build_fake_tls_sni_with_ttl(5)
                            .unwrap_or_else(|| chosen_strategy.clone());
                        engine::build_fake_tls_packets(
                            egress_ip,
                            remote_ip,
                            local_port,
                            dst_port,
                            seq_info.our_seq,
                            seq_info.their_ack,
                            first,
                            &strat,
                            None,
                        )
                    }
                    "fake_tls_seq0" => {
                        let effective_ttl =
                            proxy_fake::compute_auto_ttl(seq_info.synack_ttl, 1, 8, 12);
                        attempt.fake_ttl = effective_ttl;
                        let strat =
                            engine::Tier1Adaptive::build_fake_tls_sni_with_ttl(effective_ttl)
                                .unwrap_or_else(|| chosen_strategy.clone());
                        engine::build_fake_tls_packets_exact_seq(
                            egress_ip,
                            remote_ip,
                            local_port,
                            dst_port,
                            seq_info.our_seq,
                            seq_info.their_ack,
                            first,
                            &strat,
                            None,
                            false,
                        )
                    }
                    _ => {
                        attempt.fake_ttl = 0;
                        Vec::new()
                    }
                };
                if attempt.fake_ttl > 8 {
                    engine::apply_ipv4_ttl_override(&mut fakes, attempt.fake_ttl);
                }
                for pkt in fakes {
                    match conn_injector.send_ipv4(&pkt, remote_ip) {
                        Ok(_) => attempt.fake_tx += 1,
                        Err(_) => attempt.raw_err += 1,
                    }
                }
            }

            if chosen_name == "tls_record_split" {
                let (rec1, rec2) = proxy_fake::split_tls_record_at_midsld(first);
                if remote.write_all(&rec1).is_err() || remote.flush().is_err() {
                    return attempt;
                }
                if !rec2.is_empty() {
                    std::thread::sleep(Duration::from_millis(1));
                    if remote.write_all(&rec2).is_err() || remote.flush().is_err() {
                        return attempt;
                    }
                }
            } else {
                let (p1, p2) = proxy_fake::split_client_hello_for_stream(first);
                if remote.write_all(p1).is_err() || remote.flush().is_err() {
                    return attempt;
                }
                if !p2.is_empty() {
                    std::thread::sleep(Duration::from_millis(1));
                    if remote.write_all(p2).is_err() || remote.flush().is_err() {
                        return attempt;
                    }
                }
            }
        } else if remote.write_all(first).is_err() || remote.flush().is_err() {
            return attempt;
        }

        let _ = remote.set_read_timeout(Some(first_byte_timeout));
        let mut down_buf = [0u8; 16384];
        match remote.read(&mut down_buf) {
            Ok(n) if n > 0 => {
                attempt.first_chunk = Some(down_buf[..n].to_vec());
            }
            _ => {}
        }
        attempt
    }

    let bpf_synack = Arc::clone(&synack);
    let bpf_egress_ip = Arc::clone(&egress_ip_atomic);
    let bpf_dns = Arc::clone(&dns_ips);
    let bpf_injector = Arc::clone(&injector);
    let bpf_voice = Arc::clone(&voice_tracker);
    let bpf_handle = std::thread::Builder::new()
        .name("adpi-bpf-synack".into())
        .spawn(move || {
            let dlt = bpf.dlt();
            let mut bpf_buf = vec![0u8; bpf.buf_len()];
            while !STOP.load(Ordering::Relaxed) {
                if !darwin::sys::poll_readable(bpf.as_raw_fd(), 100) {
                    continue;
                }
                match bpf.read_raw(&mut bpf_buf) {
                    Ok(n) => {
                        let now = start.elapsed();
                        let mut recorded = false;
                        let mut voice_bursts = Vec::new();
                        let expected_src_ip =
                            Ipv4Addr::from(bpf_egress_ip.load(Ordering::Relaxed));
                        if let Ok(mut table) = bpf_synack.0.lock() {
                            for ip_pkt in darwin::parse_bpf_ipv4_packets(&bpf_buf[..n], dlt) {
                                if table.record_from_ipv4(ip_pkt, now) {
                                    recorded = true;
                                } else if ip_pkt.len() >= 28
                                    && ip_pkt[9] == adpi_packet::ip::IPPROTO_UDP
                                    && ip_pkt[8] >= 32
                                {
                                    if let Some(burst) = engine::build_passive_voice_fake_burst(
                                        ip_pkt,
                                        expected_src_ip,
                                        &bpf_dns,
                                    ) {
                                        voice_bursts.push(burst);
                                    }
                                }
                            }
                        }
                        if recorded {
                            bpf_synack.1.notify_all();
                        }
                        for (dst_ip, src_port, dst_port, fakes, orig) in voice_bursts {
                            let should_send = bpf_voice
                                .lock()
                                .map(|mut t| t.should_inject(src_port, dst_ip, dst_port, now))
                                .unwrap_or(false);
                            if !should_send {
                                continue;
                            }
                            let mut fake_tx: u64 = 0;
                            let mut raw_err: u64 = 0;
                            for pkt in &fakes {
                                match bpf_injector.send_ipv4(pkt, dst_ip) {
                                    Ok(_) => fake_tx += 1,
                                    Err(_) => raw_err += 1,
                                }
                            }
                            let orig_replayed = match bpf_injector.send_ipv4(&orig, dst_ip) {
                                Ok(_) => true,
                                Err(_) => {
                                    raw_err += 1;
                                    false
                                }
                            };
                            eprintln!(
                                "{{\"event\":\"tier1_voice_fake\",\"dst_port\":{dst_port},\"fake_tx\":{fake_tx},\"orig_replayed\":{orig_replayed},\"raw_err\":{raw_err}}}"
                            );
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("spawn bpf synack thread: {e}"))?;

    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set listener nonblocking: {e}"))?;

    let mut last_ip_check = Instant::now();
    let mut active_if = default_if.clone();
    while !STOP.load(Ordering::Relaxed) {
        if last_ip_check.elapsed() >= Duration::from_secs(3) {
            last_ip_check = Instant::now();
            let new_if = query_route_interface("1.1.1.1");
            if !new_if.is_empty() && new_if != active_if {
                let old_if = std::mem::replace(&mut active_if, new_if.clone());
                if let Ok(mut cache) = dns_cache.lock() {
                    cache.clear();
                }
                if let Ok(mut health) = ip_health.lock() {
                    health.clear();
                }
                eprintln!(
                    "{{\"event\":\"tier1_interface_changed\",\"old_if\":\"{old_if}\",\"new_if\":\"{new_if}\"}}"
                );
            }
            if let Some(new_ip) = probe_local_egress_ipv4() {
                let current_ip = Ipv4Addr::from(egress_ip_atomic.load(Ordering::Relaxed));
                if new_ip != current_ip {
                    maybe_save_learned(&adaptive, &learned_path, &last_save, true);
                    egress_ip_atomic.store(u32::from(new_ip), Ordering::Relaxed);
                    if let Ok(mut cache) = dns_cache.lock() {
                        cache.clear();
                    }
                    if let Ok(mut health) = ip_health.lock() {
                        health.clear();
                    }
                    if let Ok(mut voice) = voice_tracker.lock() {
                        voice.clear();
                    }
                    let new_subnet = engine::subnet_key_v4(new_ip);
                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let learned_loaded = adaptive
                        .lock()
                        .map(|mut a| {
                            a.switch_subnet(new_subnet.clone(), learned_path.as_deref(), now_unix)
                        })
                        .unwrap_or(0);
                    eprintln!(
                        "{{\"event\":\"tier1_network_changed\",\"subnet\":\"{new_subnet}\",\"learned_loaded\":{learned_loaded}}}"
                    );
                }
            }
        }
        let mut client = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let _ = darwin::sys::poll_readable(listener.as_raw_fd(), 50);
                continue;
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };

        if active_conns.fetch_add(1, Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
            active_conns.fetch_sub(1, Ordering::Relaxed);
            let _ = client.set_nonblocking(false);
            let _ = client.set_read_timeout(Some(Duration::from_millis(50)));
            let _ = client.set_write_timeout(Some(Duration::from_millis(50)));
            let mut b = [0u8; 1];
            let resp: &[u8] = if matches!(client.peek(&mut b), Ok(1)) && b[0] == 5 {
                &[0x05, 0x01]
            } else {
                b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"
            };
            let _ = client.write_all(resp);
            drop(client);
            continue;
        }

        let guard = ConnGuard(Arc::clone(&active_conns));
        let conn_injector = Arc::clone(&injector);
        let conn_synack = Arc::clone(&synack);
        let conn_adaptive = Arc::clone(&adaptive);
        let conn_learned_path = Arc::clone(&learned_path);
        let conn_last_save = Arc::clone(&last_save);
        let conn_ip_health = Arc::clone(&ip_health);
        let conn_dns_cache = Arc::clone(&dns_cache);
        let conn_doh_locks = Arc::clone(&doh_locks);
        let conn_dns = Arc::clone(&dns_ips);
        let conn_egress_ip = Arc::clone(&egress_ip_atomic);
        let conn_fixed = fixed_strategy.clone();

        let _ = std::thread::Builder::new()
            .name("adpi-proxy-conn".into())
            .spawn(move || {
                let _guard = guard;
                let conn_start = Instant::now();
                let _ = client.set_nonblocking(false);
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                let _ = client.set_nodelay(true);

                let mut first_byte = [0u8; 1];
                if client.read_exact(&mut first_byte).is_err() {
                    return;
                }
                let is_socks5 = first_byte[0] == 0x05;

                let (host, dst_port, candidate_ips, mut remote) = if is_socks5 {
                    let mut nmethods = [0u8; 1];
                    if client.read_exact(&mut nmethods).is_err() {
                        return;
                    }
                    if nmethods[0] == 0 {
                        let _ = client.write_all(&[5, 0xff]);
                        return;
                    }
                    let mut methods = vec![0u8; usize::from(nmethods[0])];
                    if client.read_exact(&mut methods).is_err() {
                        return;
                    }
                    let mut greeting = Vec::with_capacity(2 + methods.len());
                    greeting.push(first_byte[0]);
                    greeting.push(nmethods[0]);
                    greeting.extend_from_slice(&methods);
                    if proxy_fake::parse_socks5_greeting(&greeting) != Some(true) {
                        let _ = client.write_all(&[5, 0xff]);
                        return;
                    }
                    if client.write_all(&[5, 0]).is_err() || client.flush().is_err() {
                        return;
                    }

                    let mut req_hdr = [0u8; 4];
                    if client.read_exact(&mut req_hdr).is_err() {
                        return;
                    }
                    let mut req = Vec::with_capacity(262);
                    req.extend_from_slice(&req_hdr);
                    match req_hdr[3] {
                        1 => {
                            let mut rest = [0u8; 6];
                            if client.read_exact(&mut rest).is_err() {
                                return;
                            }
                            req.extend_from_slice(&rest);
                        }
                        3 => {
                            let mut len_buf = [0u8; 1];
                            if client.read_exact(&mut len_buf).is_err() {
                                return;
                            }
                            req.push(len_buf[0]);
                            let mut rest = vec![0u8; usize::from(len_buf[0]) + 2];
                            if client.read_exact(&mut rest).is_err() {
                                return;
                            }
                            req.extend_from_slice(&rest);
                        }
                        _ => {
                            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
                            return;
                        }
                    }

                    let Some((host, dst_port)) = proxy_fake::parse_socks5_connect(&req) else {
                        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
                        return;
                    };

                    let Ok(candidate_ips) = resolve_ranked_candidates(
                        &host,
                        dst_port,
                        None,
                        &conn_dns,
                        &conn_dns_cache,
                        &conn_doh_locks,
                        &conn_ip_health,
                        start.elapsed(),
                    ) else {
                        let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
                        return;
                    };
                    if candidate_ips.is_empty() {
                        let _ = client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
                        return;
                    }

                    let Some((_used, remote, ordered_ips)) = connect_first_reachable(
                        &host,
                        &candidate_ips,
                        dst_port,
                        Duration::from_millis(2500),
                        &conn_dns_cache,
                        &conn_ip_health,
                        start.elapsed(),
                    ) else {
                        let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
                        return;
                    };

                    if client
                        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                        .is_err()
                        || client.flush().is_err()
                    {
                        return;
                    }
                    (host, dst_port, ordered_ips, remote)
                } else {
                    // Read HTTP CONNECT request header up to MAX_CONNECT_HEADER_BYTES.
                    let mut hdr = Vec::with_capacity(512);
                    hdr.push(first_byte[0]);
                    let mut chunk = [0u8; 1024];
                    loop {
                        match client.read(&mut chunk) {
                            Ok(0) => return,
                            Ok(n) => {
                                let remaining =
                                    proxy_fake::MAX_CONNECT_HEADER_BYTES.saturating_sub(hdr.len());
                                if n > remaining {
                                    let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                                    return;
                                }
                                hdr.extend_from_slice(&chunk[..n]);
                                if hdr.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => return,
                        }
                    }

                    let Some((host, dst_port)) = proxy_fake::parse_connect_request(&hdr) else {
                        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                        return;
                    };
                    let hinted_ip = proxy_fake::parse_connect_resolved_ip(&hdr);

                    let Ok(candidate_ips) = resolve_ranked_candidates(
                        &host,
                        dst_port,
                        hinted_ip,
                        &conn_dns,
                        &conn_dns_cache,
                        &conn_doh_locks,
                        &conn_ip_health,
                        start.elapsed(),
                    ) else {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                        return;
                    };
                    if candidate_ips.is_empty() {
                        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
                        return;
                    }

                    let Some((_used, remote, ordered_ips)) = connect_first_reachable(
                        &host,
                        &candidate_ips,
                        dst_port,
                        Duration::from_millis(2500),
                        &conn_dns_cache,
                        &conn_ip_health,
                        start.elapsed(),
                    ) else {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                        return;
                    };

                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .is_err()
                    {
                        return;
                    }
                    let _ = client.flush();
                    (host, dst_port, ordered_ips, remote)
                };

                // Read first payload chunk from client (ClientHello or plain data).
                let mut first_buf = vec![0u8; 16384];
                let first_len = match client.read(&mut first_buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let first = &first_buf[..first_len];
                let is_tls = first.len() >= 6 && first[0] == 0x16 && first[1] == 0x03;

                let has_fixed_strategy = conn_fixed.is_some();
                let (mut chosen_name, chosen_strategy) = if is_tls {
                    if let Some(strat) = conn_fixed {
                        (fixed_strategy_name, strat)
                    } else {
                        let name = conn_adaptive
                            .lock()
                            .map(|mut a| a.select_tcp_strategy(&host, start.elapsed()))
                            .unwrap_or("direct");
                        let strat = engine::Tier1Adaptive::build_strategy(name)
                            .unwrap_or_else(adpi_strategies::Strategy::direct);
                        (name, strat)
                    }
                } else {
                    ("direct", adpi_strategies::Strategy::direct())
                };

                let first_timeout = if candidate_ips.len() > 1 {
                    Duration::from_millis(2500)
                } else {
                    Duration::from_millis(4000)
                };
                let mut used_ip = candidate_ips[0];
                let mut ip_retry = false;
                let mut attempt = send_first_and_wait(
                    &mut remote,
                    Ipv4Addr::from(conn_egress_ip.load(Ordering::Relaxed)),
                    used_ip,
                    dst_port,
                    first,
                    is_tls,
                    chosen_name,
                    &chosen_strategy,
                    first_timeout,
                    &conn_injector,
                    &conn_synack,
                    start,
                );

                if attempt.first_chunk.is_none() {
                    let now = start.elapsed();
                    if let Ok(mut health) = conn_ip_health.lock() {
                        health.mark_failed(used_ip, now);
                    }
                    if let Ok(mut cache) = conn_dns_cache.lock() {
                        cache.invalidate(&host);
                    }
                    let retry_ip = if conn_start.elapsed() < MAX_RETRY_BUDGET {
                        let mut candidate = conn_ip_health.lock().ok().and_then(|h| {
                            candidate_ips[1..]
                                .iter()
                                .copied()
                                .find(|&ip| !h.is_degraded(ip, now))
                        });
                        if candidate.is_none() {
                            let alt_safe =
                                discover_alternate_safe_ipv4s(&host, &conn_dns, &conn_ip_health);
                            candidate = alt_safe.into_iter().find(|&ip| ip != used_ip);
                        }
                        candidate
                    } else {
                        None
                    };
                    if let Some(next_ip) = retry_ip {
                        ip_retry = true;
                        if let Ok(mut retry_remote) = TcpStream::connect_timeout(
                            &SocketAddr::from((next_ip, dst_port)),
                            Duration::from_millis(2500),
                        ) {
                            let _ = retry_remote.set_nodelay(true);
                            let retry_attempt = send_first_and_wait(
                                &mut retry_remote,
                                Ipv4Addr::from(conn_egress_ip.load(Ordering::Relaxed)),
                                next_ip,
                                dst_port,
                                first,
                                is_tls,
                                chosen_name,
                                &chosen_strategy,
                                Duration::from_millis(4000),
                                &conn_injector,
                                &conn_synack,
                                start,
                            );
                            if retry_attempt.first_chunk.is_none() {
                                if let Ok(mut health) = conn_ip_health.lock() {
                                    health.mark_failed(next_ip, start.elapsed());
                                }
                            } else {
                                used_ip = next_ip;
                                remote = retry_remote;
                            }
                            attempt = retry_attempt;
                        }
                    }
                }

                let mut strategy_retry = false;
                let mut recorded_original_failure = false;
                if attempt.first_chunk.is_none() && is_tls && !has_fixed_strategy {
                    let now = start.elapsed();
                    let unix_now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let (next_name, changed) = if let Ok(mut adapt) = conn_adaptive.lock() {
                        let changed = adapt.record_outcome_with_wall_time(
                            &host,
                            chosen_name,
                            false,
                            now,
                            unix_now,
                        );
                        recorded_original_failure = true;
                        (adapt.select_tcp_strategy(&host, now), changed)
                    } else {
                        (chosen_name, false)
                    };
                    if changed {
                        maybe_save_learned(&conn_adaptive, &conn_learned_path, &conn_last_save, false);
                    }
                    if next_name != chosen_name && conn_start.elapsed() < MAX_RETRY_BUDGET {
                        let retry_target_ip = conn_ip_health
                            .lock()
                            .ok()
                            .and_then(|h| {
                                candidate_ips
                                    .iter()
                                    .copied()
                                    .find(|&ip| !h.is_degraded(ip, now))
                            })
                            .unwrap_or(used_ip);
                        if let Ok(mut retry_remote) = TcpStream::connect_timeout(
                            &SocketAddr::from((retry_target_ip, dst_port)),
                            Duration::from_millis(2500),
                        ) {
                            let _ = retry_remote.set_nodelay(true);
                            let next_strategy = engine::Tier1Adaptive::build_strategy(next_name)
                                .unwrap_or_else(adpi_strategies::Strategy::direct);
                            let retry_attempt = send_first_and_wait(
                                &mut retry_remote,
                                Ipv4Addr::from(conn_egress_ip.load(Ordering::Relaxed)),
                                retry_target_ip,
                                dst_port,
                                first,
                                is_tls,
                                next_name,
                                &next_strategy,
                                Duration::from_millis(3500),
                                &conn_injector,
                                &conn_synack,
                                start,
                            );
                            strategy_retry = true;
                            recorded_original_failure = false;
                            chosen_name = next_name;
                            used_ip = retry_target_ip;
                            remote = retry_remote;
                            attempt = retry_attempt;
                        }
                    }
                }

                let mut downstream_bytes = 0u64;
                if let Some(first_chunk) = attempt.first_chunk {
                    if client.write_all(&first_chunk).is_ok() {
                        downstream_bytes += first_chunk.len() as u64;
                        let _ = client.set_read_timeout(Some(Duration::from_secs(120)));
                        let _ = remote.set_read_timeout(Some(Duration::from_secs(120)));

                        let upstream_handle = match (client.try_clone(), remote.try_clone()) {
                            (Ok(mut c_in), Ok(mut r_out)) => Some(std::thread::spawn(move || {
                                let mut buf = [0u8; 16384];
                                loop {
                                    match c_in.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if r_out.write_all(&buf[..n]).is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                let _ = r_out.shutdown(Shutdown::Write);
                            })),
                            _ => None,
                        };

                        let mut down_buf = [0u8; 16384];
                        loop {
                            match remote.read(&mut down_buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if client.write_all(&down_buf[..n]).is_err() {
                                        break;
                                    }
                                    downstream_bytes += n as u64;
                                }
                            }
                        }
                        let _ = client.shutdown(Shutdown::Both);
                        if let Some(handle) = upstream_handle {
                            let _ = handle.join();
                        }
                    }
                }

                if downstream_bytes > 0 {
                    if let Ok(mut health) = conn_ip_health.lock() {
                        health.mark_ok(used_ip);
                        health.remember_host_ip(&host, used_ip);
                    }
                }

                if is_tls && !recorded_original_failure {
                    let unix_now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let changed = conn_adaptive
                        .lock()
                        .map(|mut adapt| {
                            adapt.record_outcome_with_wall_time(
                                &host,
                                chosen_name,
                                downstream_bytes > 0,
                                start.elapsed(),
                                unix_now,
                            )
                        })
                        .unwrap_or(false);
                    if changed {
                        maybe_save_learned(&conn_adaptive, &conn_learned_path, &conn_last_save, false);
                    }
                }

                let synack_hit = attempt.synack_hit;
                let synack_ttl = attempt.synack_ttl;
                let fake_tx = attempt.fake_tx;
                let raw_err = attempt.raw_err;
                let fake_ttl = if fake_tx == 0 { 0 } else { attempt.fake_ttl };

                eprintln!(
                    "{{\"event\":\"tier1_proxy_conn\",\"strategy\":\"{chosen_name}\",\"synack_hit\":{synack_hit},\"synack_ttl\":{synack_ttl},\"fake_ttl\":{fake_ttl},\"fake_tx\":{fake_tx},\"raw_err\":{raw_err},\"ip_retry\":{ip_retry},\"strategy_retry\":{strategy_retry},\"downstream_bytes\":{downstream_bytes}}}"
                );
            });
    }

    STOP.store(true, Ordering::Relaxed);
    maybe_save_learned(&adaptive, &learned_path, &last_save, true);
    let _ = bpf_handle.join();
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let res = parse_cli_args(&args).and_then(|cli| match cli.mode {
        CliMode::DryRun => run_dry(&cli.path, &cli.strategy, &cli.resolve_hosts),
        #[cfg(target_os = "macos")]
        CliMode::Run => run_live(&cli.path, &cli.strategy, &cli.resolve_hosts),
        #[cfg(target_os = "macos")]
        CliMode::ProxyFake { port } => run_proxy_fake(port, &cli.strategy),
        #[cfg(target_os = "macos")]
        CliMode::CleanHosts => clean_hosts_pins(),
    });
    if let Err(err) = res {
        eprintln!("{err}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_model::Ipv4Cidr;

    #[test]
    fn route_guard_rejects_broad_lan_tailscale_and_dns() {
        let dns = "1.1.1.1".parse::<Ipv4Addr>().unwrap();
        for bad in [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.1.0/24",
            "224.0.0.0/4",
            "1.1.1.0/24",
        ] {
            let cidr = Ipv4Cidr::parse(bad).unwrap();
            assert!(
                route_guard::validate_scoped_cidr(cidr, &[dns]).is_err(),
                "{bad} must be rejected"
            );
        }
        let ok = Ipv4Cidr::parse("203.0.113.0/24").unwrap();
        assert!(route_guard::validate_scoped_cidr(ok, &[dns]).is_ok());
    }

    #[test]
    fn route_guard_rejects_secondary_dns_from_scutil_output() {
        let sample = "\
DNS configuration
resolver #1
  nameserver[0] : 1.1.1.1
  nameserver[1] : 8.8.8.8
  nameserver[2] : 2001:4860:4860::8888
resolver #2
  nameserver[0] : 9.9.9.9
  nameserver[1] : 1.1.1.1
";
        let dns_ips = parse_scutil_dns_ipv4s(sample);
        assert_eq!(
            dns_ips,
            vec![
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(9, 9, 9, 9),
            ]
        );
        let secondary_cidr = Ipv4Cidr::parse("8.8.8.0/24").unwrap();
        assert!(route_guard::validate_scoped_cidr(secondary_cidr, &dns_ips).is_err());
        assert!(route_guard::validate_route_set(&[secondary_cidr], &dns_ips).is_err());
        let tertiary_cidr = Ipv4Cidr::parse("9.9.9.0/24").unwrap();
        assert!(route_guard::validate_scoped_cidr(tertiary_cidr, &dns_ips).is_err());
        let safe_cidr = Ipv4Cidr::parse("203.0.113.0/24").unwrap();
        assert!(route_guard::validate_route_set(&[safe_cidr], &dns_ips).is_ok());
    }

    #[test]
    fn vpn_coexistence_yields_on_tunnel_default_route() {
        assert!(route_guard::check_vpn_coexistence("en0").is_ok());
        for tunnel in ["utun0", "utun4", "ppp0", "ipsec0", "wg0"] {
            assert!(route_guard::check_vpn_coexistence(tunnel).is_err());
        }
    }

    #[test]
    fn utun_framing_and_darwin_raw_byte_order() {
        let mut pkt = [0u8; 40];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // IP_MF
        let framed = darwin::encode_utun_ipv4(&pkt);
        assert_eq!(&framed[..4], &2u32.to_be_bytes());
        assert_eq!(darwin::decode_utun_ipv4(&framed).unwrap(), &pkt);

        let mut v6 = framed.clone();
        v6[..4].copy_from_slice(&darwin::DARWIN_AF_INET6.to_be_bytes());
        assert!(darwin::decode_utun_ipv4(&v6).is_none());

        let darwin_pkt = darwin::prepare_ipv4_for_darwin_raw(&pkt).unwrap();
        assert_eq!(u16::from_ne_bytes([darwin_pkt[2], darwin_pkt[3]]), 40);
        assert_eq!(u16::from_ne_bytes([darwin_pkt[6], darwin_pkt[7]]), 0x2000);
    }

    fn build_synthetic_client_hello_packet(src: Ipv4Addr, dst: Ipv4Addr, sni: &str) -> Vec<u8> {
        // Build TLS SNI extension
        let sni_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        let ext_len = 2 + list_len;
        sni_ext.extend_from_slice(&0u16.to_be_bytes()); // server_name extension type
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0); // host_name type
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        // ClientHello body
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods len
        body.push(0); // null compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        // Handshake header (type 1 = ClientHello)
        let hs_len = body.len();
        let mut tls = Vec::with_capacity(5 + 4 + hs_len);
        let record_len = (4 + hs_len) as u16;
        tls.extend_from_slice(&[0x16, 0x03, 0x01]); // Handshake, TLS 1.0 record version
        tls.extend_from_slice(&record_len.to_be_bytes());
        tls.push(0x01); // ClientHello
        tls.push(((hs_len >> 16) & 0xff) as u8);
        tls.push(((hs_len >> 8) & 0xff) as u8);
        tls.push((hs_len & 0xff) as u8);
        tls.extend_from_slice(&body);

        // IPv4 (20) + TCP (20) + TLS payload
        let total_len = (40 + tls.len()) as u16;
        let mut pkt = vec![0u8; 40 + tls.len()];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = adpi_packet::IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());

        // TCP header
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes()); // src port
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes()); // dst port
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq
        pkt[28..32].copy_from_slice(&2000u32.to_be_bytes()); // ack
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[33] = adpi_packet::TCP_FLAG_ACK | adpi_packet::TCP_FLAG_PSH;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes()); // window

        pkt[40..].copy_from_slice(&tls);
        adpi_packet::checksum::fix_ipv4_checksum(&mut pkt).unwrap();
        adpi_packet::checksum::fix_tcp_checksum(&mut pkt).unwrap();
        pkt
    }

    #[test]
    fn pipeline_processes_outbound_packet_with_direct_fail_open() {
        let strategy = adpi_strategies::Strategy::direct();
        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[16..20].copy_from_slice(&[203, 0, 113, 1]);
        let (plan, dst) = engine::transform_outbound_ipv4(&pkt, None, &strategy);
        assert_eq!(plan.outputs.len(), 1);
        assert_eq!(dst, Some(Ipv4Addr::new(203, 0, 113, 1)));
    }

    #[test]
    fn snat_rewrites_src_ipv4_and_preserves_valid_checksums() {
        let utun_src = Ipv4Addr::new(198, 18, 250, 1);
        let egress_ip = Ipv4Addr::new(192, 0, 2, 10);
        let dst = Ipv4Addr::new(203, 0, 113, 5);
        let pkt = build_synthetic_client_hello_packet(utun_src, dst, "example.com");

        let rewritten = engine::rewrite_src_ipv4(&pkt, egress_ip).expect("SNAT must succeed");
        assert_eq!(
            Ipv4Addr::new(rewritten[12], rewritten[13], rewritten[14], rewritten[15]),
            egress_ip
        );
        let expected_ip_sum = adpi_packet::checksum::ipv4_header_checksum(&rewritten).unwrap();
        let actual_ip_sum = u16::from_be_bytes([rewritten[10], rewritten[11]]);
        assert_eq!(actual_ip_sum, expected_ip_sum);

        let expected_tcp_sum = adpi_packet::checksum::tcp_checksum(&rewritten).unwrap();
        let actual_tcp_sum = u16::from_be_bytes([rewritten[36], rewritten[37]]);
        assert_eq!(actual_tcp_sum, expected_tcp_sum);

        // Ensure transform_outbound_ipv4 also applies SNAT before strategy.
        let strategy = adpi_strategies::Strategy::direct();
        let (plan, dst_out) = engine::transform_outbound_ipv4(&pkt, Some(egress_ip), &strategy);
        assert_eq!(dst_out, Some(dst));
        assert_eq!(plan.outputs.len(), 1);
        let out_bytes = &plan.outputs[0].bytes;
        assert_eq!(
            Ipv4Addr::new(out_bytes[12], out_bytes[13], out_bytes[14], out_bytes[15]),
            egress_ip
        );
    }

    #[test]
    fn tls_record_split_splits_synthetic_client_hello() {
        let pkt = build_synthetic_client_hello_packet(
            Ipv4Addr::new(198, 18, 250, 1),
            Ipv4Addr::new(203, 0, 113, 5),
            "example.com",
        );
        let egress_ip = Ipv4Addr::new(192, 0, 2, 10);
        let strategy = build_strategy("tls_record_split").unwrap();
        let (plan, dst) = engine::transform_outbound_ipv4(&pkt, Some(egress_ip), &strategy);
        assert_eq!(dst, Some(Ipv4Addr::new(203, 0, 113, 5)));
        assert!(
            plan.outputs.len() >= 2,
            "expected split outputs >= 2, got {}",
            plan.outputs.len()
        );
        for out in &plan.outputs {
            assert_eq!(
                Ipv4Addr::new(out.bytes[12], out.bytes[13], out.bytes[14], out.bytes[15]),
                egress_ip
            );
        }
    }

    #[test]
    fn fake_tls_emits_fake_packets_for_synthetic_client_hello() {
        let pkt = build_synthetic_client_hello_packet(
            Ipv4Addr::new(198, 18, 250, 1),
            Ipv4Addr::new(203, 0, 113, 5),
            "example.com",
        );
        let egress_ip = Ipv4Addr::new(192, 0, 2, 10);
        let strategy = build_strategy("fake_tls").unwrap();
        let (plan, dst) = engine::transform_outbound_ipv4(&pkt, Some(egress_ip), &strategy);
        assert_eq!(dst, Some(Ipv4Addr::new(203, 0, 113, 5)));
        assert!(
            !plan.fake_packets.is_empty(),
            "expected fake_tls to emit fake_packets"
        );
        assert_eq!(
            Ipv4Addr::new(
                plan.outputs[0].bytes[12],
                plan.outputs[0].bytes[13],
                plan.outputs[0].bytes[14],
                plan.outputs[0].bytes[15],
            ),
            egress_ip
        );
    }

    #[test]
    fn cli_parser_accepts_known_and_rejects_unknown_strategies() {
        let default_args = vec!["--dry-run".into(), "config/domains.toml".into()];
        let parsed = parse_cli_args(&default_args).unwrap();
        assert_eq!(parsed.strategy, "adaptive");
        assert!(parsed.resolve_hosts.is_empty());

        for valid in [
            "adaptive",
            "direct",
            "tls_record_split",
            "fake_tls",
            "fake_tls_sni",
            "fake_tls_seq0",
            "fake_tls_ttl5",
            "fake_tls_ttl64",
            "fake_tls_md5",
            "fake_tls_autottl",
        ] {
            let args = vec![
                "--dry-run".into(),
                "config/domains.toml".into(),
                "--strategy".into(),
                valid.into(),
            ];
            let parsed = parse_cli_args(&args).unwrap();
            assert_eq!(parsed.strategy, valid);
        }

        #[cfg(target_os = "macos")]
        {
            let proxy_args = vec![
                "--proxy-fake".into(),
                "10810".into(),
                "--strategy".into(),
                "fake_tls_sni".into(),
            ];
            let parsed = parse_cli_args(&proxy_args).unwrap();
            assert_eq!(parsed.mode, CliMode::ProxyFake { port: 10810 });
            assert_eq!(parsed.strategy, "fake_tls_sni");

            let priv_port = vec!["--proxy-fake".into(), "443".into()];
            assert!(parse_cli_args(&priv_port).is_err());

            let conflict = vec![
                "--proxy-fake".into(),
                "10810".into(),
                "--dry-run".into(),
                "config/domains.toml".into(),
            ];
            assert!(parse_cli_args(&conflict).is_err());

            let clean_hosts = vec!["--clean-hosts".into()];
            let parsed = parse_cli_args(&clean_hosts).unwrap();
            assert_eq!(parsed.mode, CliMode::CleanHosts);
            assert!(parsed.path.is_empty());

            let clean_conflict = vec![
                "--clean-hosts".into(),
                "--dry-run".into(),
                "config/domains.toml".into(),
            ];
            assert!(parse_cli_args(&clean_conflict).is_err());
        }

        let bad_args = vec![
            "--dry-run".into(),
            "config/domains.toml".into(),
            "--strategy".into(),
            "nonexistent_strategy".into(),
        ];
        assert!(parse_cli_args(&bad_args).is_err());

        let sample_ifconfig = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1%en0 prefixlen 64 scopeid 0xe
\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
";
        assert_eq!(
            parse_ifconfig_ipv4(sample_ifconfig),
            Some(Ipv4Addr::new(192, 0, 2, 10))
        );
    }

    #[test]
    fn tier1_adaptive_failover_chain_and_recovery() {
        use std::time::Duration;

        let mut adaptive = engine::Tier1Adaptive::new();
        let dst = Ipv4Addr::new(203, 0, 113, 42);
        let t0 = Duration::from_secs(10);

        assert_eq!(adaptive.select_tcp_strategy(dst, t0), "fake_tls_sni");

        // 1 failure opens fake_tls_sni -> failover to fake_tls_ttl64.
        adaptive.record_outcome(dst, "fake_tls_sni", false, t0);
        assert_eq!(
            adaptive.select_tcp_strategy(dst, t0 + Duration::from_secs(1)),
            "fake_tls_ttl64"
        );

        // 1 failure on fake_tls_ttl64 -> failover to fake_tls_md5.
        adaptive.record_outcome(dst, "fake_tls_ttl64", false, t0 + Duration::from_secs(1));
        assert_eq!(
            adaptive.select_tcp_strategy(dst, t0 + Duration::from_secs(2)),
            "fake_tls_md5"
        );

        // 1 failure on fake_tls_md5 -> failover to fake_tls_autottl.
        adaptive.record_outcome(dst, "fake_tls_md5", false, t0 + Duration::from_secs(2));
        assert_eq!(
            adaptive.select_tcp_strategy(dst, t0 + Duration::from_secs(3)),
            "fake_tls_autottl"
        );

        // 1 failure on fake_tls_autottl -> failover to fake_tls.
        adaptive.record_outcome(dst, "fake_tls_autottl", false, t0 + Duration::from_secs(3));
        assert_eq!(
            adaptive.select_tcp_strategy(dst, t0 + Duration::from_secs(4)),
            "fake_tls"
        );

        // 1 failure on fake_tls -> failover to tls_record_split.
        adaptive.record_outcome(dst, "fake_tls", false, t0 + Duration::from_secs(4));
        assert_eq!(
            adaptive.select_tcp_strategy(dst, t0 + Duration::from_secs(5)),
            "tls_record_split"
        );

        // 1 failure on tls_record_split -> failover to direct.
        adaptive.record_outcome(dst, "tls_record_split", false, t0 + Duration::from_secs(5));
        assert_eq!(
            adaptive.select_tcp_strategy(dst, t0 + Duration::from_secs(6)),
            "direct"
        );

        // After 30s cooldown, fake_tls_sni becomes eligible for a half-open probe.
        let t_probe = t0 + Duration::from_secs(35);
        assert_eq!(adaptive.select_tcp_strategy(dst, t_probe), "fake_tls_sni");
        adaptive.record_outcome(dst, "fake_tls_sni", true, t_probe);
        assert_eq!(
            adaptive.select_tcp_strategy(dst, t_probe + Duration::from_secs(1)),
            "fake_tls_sni"
        );
    }

    #[test]
    fn resolve_hosts_parsing_dedups_trims_and_rejects_invalid() {
        let hosts = parse_host_list(" Example.COM , cdn.example.net, example.com ").unwrap();
        assert_eq!(hosts, vec!["example.com", "cdn.example.net"]);

        for bad in [
            "",
            "   ",
            "example.com,",
            "a..b",
            "bad host",
            "https://example.com",
            "-bad.com",
        ] {
            assert!(
                parse_host_list(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        let args = vec![
            "--dry-run".into(),
            "config/domains.toml".into(),
            "--resolve-hosts".into(),
            " Example.com, example.net ,example.com ".into(),
        ];
        let parsed = parse_cli_args(&args).unwrap();
        assert_eq!(parsed.strategy, "adaptive");
        assert_eq!(parsed.resolve_hosts, vec!["example.com", "example.net"]);
    }
}
