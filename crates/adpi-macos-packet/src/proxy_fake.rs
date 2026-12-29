//! Zero-`utun`, zero-route, zero-PF, zero-RST local HTTP CONNECT proxy helpers.
//!
//! Tracks inbound TCP `SYN+ACK` sequence numbers observed via BPF so the proxy
//! can inject matching fake TLS ClientHello packets via `SOCK_RAW` + `IP_HDRINCL`
//! immediately before writing the real ClientHello on a normal XNU TCP socket.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use adpi_packet::ip::IPPROTO_TCP;
use adpi_packet::IPV4_MIN_HEADER_LEN;

/// Maximum number of concurrent `SYN+ACK` entries tracked.
pub const MAX_SYNACK_ENTRIES: usize = 4096;
/// Expiry window for recorded `SYN+ACK` entries.
pub const SYNACK_TTL: Duration = Duration::from_secs(30);
/// Maximum accepted HTTP `CONNECT` request header size.
pub const MAX_CONNECT_HEADER_BYTES: usize = 8192;

/// Lookup key matching an outbound proxy TCP socket to its inbound `SYN+ACK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SynAckKey {
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

/// Sequence numbers derived from an inbound `SYN+ACK` for outbound fake injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynAckSeq {
    pub our_seq: u32,
    pub their_ack: u32,
    pub synack_ttl: u8,
    pub synack_ts: Option<(u32, u32)>,
    pub recorded_at: Duration,
}

/// Parses RFC 7323 TCP Timestamp option (`Kind=8, Len=10`) from a TCP header.
///
/// Returns `Some((peer_tsval, our_tsval_echoed))` when present.
#[must_use]
pub fn parse_tcp_timestamp_option(tcp: &[u8]) -> Option<(u32, u32)> {
    if tcp.len() < 20 {
        return None;
    }
    let data_offset = usize::from(tcp[12] >> 4) * 4;
    if data_offset <= 20 || tcp.len() < data_offset {
        return None;
    }
    let opts = &tcp[20..data_offset];
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,  // End of Option List
            1 => i += 1, // NOP
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = usize::from(opts[i + 1]);
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == 8 && len == 10 {
                    let tsval =
                        u32::from_be_bytes([opts[i + 2], opts[i + 3], opts[i + 4], opts[i + 5]]);
                    let tsecr =
                        u32::from_be_bytes([opts[i + 6], opts[i + 7], opts[i + 8], opts[i + 9]]);
                    return Some((tsval, tsecr));
                }
                i += len;
            }
        }
    }
    None
}

/// Computes an `auto_ttl` value from an inbound `SYN+ACK` IPv4 TTL.
#[must_use]
pub fn compute_auto_ttl(synack_ttl: u8, delta: u8, min_ttl: u8, max_ttl: u8) -> u8 {
    let initial_ttl: u8 = if synack_ttl <= 64 {
        64
    } else if synack_ttl <= 128 {
        128
    } else {
        255
    };
    let hops = initial_ttl.saturating_sub(synack_ttl);
    hops.saturating_sub(delta).clamp(min_ttl, max_ttl)
}

/// Bounded map of recent inbound `SYN+ACK` sequence numbers.
#[derive(Default)]
pub struct SynAckTable {
    entries: HashMap<SynAckKey, SynAckSeq>,
}

impl SynAckTable {
    /// Creates an empty `SynAckTable`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses an IPv4 packet and records sequence numbers if it is a TCP `SYN+ACK`.
    pub fn record_from_ipv4(&mut self, ip_pkt: &[u8], now: Duration) -> bool {
        if ip_pkt.len() < IPV4_MIN_HEADER_LEN || (ip_pkt[0] >> 4) != 4 {
            return false;
        }
        let ihl = usize::from(ip_pkt[0] & 0x0f) * 4;
        if ihl < IPV4_MIN_HEADER_LEN || ip_pkt.len() < ihl {
            return false;
        }
        let total_len = usize::from(u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]));
        if total_len < ihl || ip_pkt.len() < total_len {
            return false;
        }
        let flags_frag = u16::from_be_bytes([ip_pkt[6], ip_pkt[7]]);
        if (flags_frag & 0x3fff) != 0 {
            return false;
        }
        if ip_pkt[9] != IPPROTO_TCP {
            return false;
        }
        let tcp = &ip_pkt[ihl..total_len];
        if tcp.len() < 20 {
            return false;
        }
        let tcp_flags = tcp[13];
        if (tcp_flags & 0x12) != 0x12 {
            return false;
        }

        let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let tcp_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let tcp_ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);

        let key = SynAckKey {
            local_port: dst_port,
            remote_ip: src_ip,
            remote_port: src_port,
        };
        let val = SynAckSeq {
            our_seq: tcp_ack,
            their_ack: tcp_seq.wrapping_add(1),
            synack_ttl: ip_pkt[8],
            synack_ts: parse_tcp_timestamp_option(tcp),
            recorded_at: now,
        };

        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_SYNACK_ENTRIES {
            self.entries
                .retain(|_, v| now.saturating_sub(v.recorded_at) < SYNACK_TTL);
            if self.entries.len() >= MAX_SYNACK_ENTRIES {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.recorded_at)
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }

        self.entries.insert(key, val);
        true
    }

    /// Removes and returns the entry for `key` if present and not expired.
    pub fn take(&mut self, key: SynAckKey, now: Duration) -> Option<SynAckSeq> {
        let val = self.entries.remove(&key)?;
        if now.saturating_sub(val.recorded_at) < SYNACK_TTL {
            Some(val)
        } else {
            None
        }
    }

    /// Returns the number of currently stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !host.contains("..")
}

/// Parses an HTTP `CONNECT host:port HTTP/1.<0|1>` request header.
#[must_use]
pub fn parse_connect_request(buf: &[u8]) -> Option<(String, u16)> {
    if buf.len() > MAX_CONNECT_HEADER_BYTES {
        return None;
    }
    let line_end = buf.iter().position(|&b| b == b'\n')?;
    let mut line = &buf[..line_end];
    if line.ends_with(b"\r") {
        line = &line[..line.len() - 1];
    }
    let line_str = std::str::from_utf8(line).ok()?;
    let mut parts = line_str.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if method != "CONNECT" || (version != "HTTP/1.0" && version != "HTTP/1.1") {
        return None;
    }
    if target.starts_with('[') {
        return None;
    }
    let (host, port_str) = target.rsplit_once(':')?;
    if !is_valid_hostname(host) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

/// Returns `true` for hosts whose system DNS is commonly poisoned and should
/// prefer an alternate DNS resolver (`1.1.1.1`/`8.8.8.8`) when no valid
/// `X-AdaptiveDPI-Resolved-IP` header is provided.
#[must_use]
pub fn is_dns_pinned_host(host: &str) -> bool {
    let normalized = host
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    normalized == "tr.rbxcdn.com"
        || normalized == "yt3.ggpht.com"
        || normalized.ends_with(".rbxcdn.com")
        || normalized == "instagram.com"
        || normalized.ends_with(".instagram.com")
        || normalized == "cdninstagram.com"
        || normalized.ends_with(".cdninstagram.com")
        || normalized == "fbcdn.net"
        || normalized.ends_with(".fbcdn.net")
        || normalized == "soundcloud.com"
        || normalized.ends_with(".soundcloud.com")
        || normalized == "sndcdn.com"
        || normalized.ends_with(".sndcdn.com")
}

/// Parses an optional `X-AdaptiveDPI-Resolved-IP: <ipv4>` header from an HTTP
/// `CONNECT` request header block. Stops scanning at the first blank line.
#[must_use]
pub fn parse_connect_resolved_ip(buf: &[u8]) -> Option<Ipv4Addr> {
    let mut lines = buf.split(|&b| b == b'\n');
    // Skip request line.
    lines.next()?;
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        let Ok(line_str) = std::str::from_utf8(line) else {
            continue;
        };
        let Some((name, value)) = line_str.split_once(':') else {
            continue;
        };
        if name
            .trim()
            .eq_ignore_ascii_case("x-adaptivedpi-resolved-ip")
        {
            return value.trim().parse::<Ipv4Addr>().ok();
        }
    }
    None
}

/// Parses a SOCKS5 client greeting `[0x05, nmethods, methods...]`.
/// Returns `Some(true)` if No-Auth (`0x00`) is offered, `Some(false)` if valid
/// SOCKS5 without No-Auth, or `None` if malformed/incomplete.
#[must_use]
pub fn parse_socks5_greeting(buf: &[u8]) -> Option<bool> {
    if buf.len() < 2 || buf[0] != 5 || buf[1] < 1 {
        return None;
    }
    let n = usize::from(buf[1]);
    if buf.len() < 2 + n {
        return None;
    }
    Some(buf[2..2 + n].contains(&0))
}

/// Parses a SOCKS5 `CONNECT` request (`ver=5, cmd=1, rsv=0`).
/// Supports IPv4 (`atyp=1`) and domain name (`atyp=3`). Rejects IPv6 (`atyp=4`)
/// and port 0.
#[must_use]
pub fn parse_socks5_connect(buf: &[u8]) -> Option<(String, u16)> {
    if buf.len() < 4 || buf[0] != 5 || buf[1] != 1 || buf[2] != 0 {
        return None;
    }
    match buf[3] {
        1 => {
            if buf.len() < 10 {
                return None;
            }
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            if port == 0 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            Some((ip.to_string(), port))
        }
        3 => {
            if buf.len() < 5 {
                return None;
            }
            let len = usize::from(buf[4]);
            if buf.len() < 5 + len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&buf[5..5 + len]).ok()?;
            if !is_valid_hostname(host) {
                return None;
            }
            let port = u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]);
            if port == 0 {
                return None;
            }
            Some((host.to_ascii_lowercase(), port))
        }
        _ => None,
    }
}

/// Splits a TLS Handshake record (`0x16 0x03 ...`) after byte 6 for stream-level splitting.
#[must_use]
pub fn split_client_hello_for_stream(hello: &[u8]) -> (&[u8], &[u8]) {
    if hello.len() > 6 && hello[0] == 0x16 && hello[1] == 0x03 {
        hello.split_at(6)
    } else {
        (hello, &[])
    }
}

/// Splits a TLS `ClientHello` into pure TCP byte slices at semantic `sni` and
/// `midsld` boundaries (no TLS record header rewriting).
///
/// Falls back to [`split_client_hello_for_stream`] when SNI offsets are unavailable.
#[must_use]
pub fn split_tcp_at_sni_and_midsld(hello: &[u8]) -> Vec<&[u8]> {
    if let Ok(info) = adpi_packet::tls::client_hello_info(hello) {
        if info.host_name_len >= 2
            && info.host_name_offset > 0
            && info.host_name_offset + info.host_name_len <= hello.len()
        {
            let sni = info.host_name_offset;
            let midsld = sni + (info.host_name_len / 2);
            if sni < midsld && midsld < hello.len() {
                return vec![&hello[..sni], &hello[sni..midsld], &hello[midsld..]];
            }
        }
    }
    let (p1, p2) = split_client_hello_for_stream(hello);
    if p2.is_empty() {
        vec![p1]
    } else {
        vec![p1, p2]
    }
}

/// Splits a TLS `ClientHello` record into two valid TLS Handshake records right
/// in the middle of the SNI hostname (`midsld`), falling back to a 6-byte
/// stream split if the record cannot be parsed.
#[must_use]
pub fn split_tls_record_at_midsld(hello: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if let Ok(info) = adpi_packet::tls::client_hello_info(hello) {
        if info.record_len >= 5 && info.record_len <= hello.len() && info.host_name_len >= 2 {
            let split_abs = info.host_name_offset + (info.host_name_len / 2);
            if split_abs > 5 && split_abs < info.record_len {
                let len1 = (split_abs - 5) as u16;
                let len2 = (info.record_len - split_abs) as u16;
                let len1_bytes = len1.to_be_bytes();
                let len2_bytes = len2.to_be_bytes();

                let mut rec1 = Vec::with_capacity(5 + usize::from(len1));
                rec1.extend_from_slice(&[
                    hello[0],
                    hello[1],
                    hello[2],
                    len1_bytes[0],
                    len1_bytes[1],
                ]);
                rec1.extend_from_slice(&hello[5..split_abs]);

                let trailing = &hello[info.record_len..];
                let mut rec2 = Vec::with_capacity(5 + usize::from(len2) + trailing.len());
                rec2.extend_from_slice(&[
                    hello[0],
                    hello[1],
                    hello[2],
                    len2_bytes[0],
                    len2_bytes[1],
                ]);
                rec2.extend_from_slice(&hello[split_abs..info.record_len]);
                rec2.extend_from_slice(trailing);

                return (rec1, rec2);
            }
        }
    }
    let (p1, p2) = split_client_hello_for_stream(hello);
    (p1.to_vec(), p2.to_vec())
}

/// Builds a standard RFC 1035 recursion-desired UDP DNS query for an `A` record.
#[must_use]
pub fn build_dns_a_query(host: &str, txid: u16) -> Option<Vec<u8>> {
    if !is_valid_hostname(host) {
        return None;
    }
    let mut pkt = Vec::with_capacity(12 + host.len() + 2 + 4);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label terminator
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Some(pkt)
}

fn skip_dns_name(resp: &[u8], mut offset: usize) -> Option<usize> {
    let mut steps = 0usize;
    loop {
        if steps >= resp.len() || offset >= resp.len() {
            return None;
        }
        steps += 1;
        let len = resp[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xC0 == 0xC0 {
            return (offset + 2 <= resp.len()).then_some(offset + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        offset = offset.checked_add(1)?.checked_add(usize::from(len))?;
        if offset > resp.len() {
            return None;
        }
    }
}

/// Parses unique IPv4 `A` records from a DNS UDP response matching `txid`.
#[must_use]
pub fn parse_dns_a_response(resp: &[u8], txid: u16) -> Vec<Ipv4Addr> {
    if resp.len() < 12 {
        return Vec::new();
    }
    let resp_txid = u16::from_be_bytes([resp[0], resp[1]]);
    if resp_txid != txid || (resp[2] & 0x80) == 0 || (resp[3] & 0x0f) != 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, offset) else {
            return Vec::new();
        };
        if next.checked_add(4).is_none_or(|end| end > resp.len()) {
            return Vec::new();
        }
        offset = next + 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(resp, offset) else {
            break;
        };
        if next.checked_add(10).is_none_or(|end| end > resp.len()) {
            break;
        }
        let rr_type = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rr_class = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let _ttl = u32::from_be_bytes([
            resp[next + 4],
            resp[next + 5],
            resp[next + 6],
            resp[next + 7],
        ]);
        let rdlength = u16::from_be_bytes([resp[next + 8], resp[next + 9]]);
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(usize::from(rdlength)) else {
            break;
        };
        if rdata_end > resp.len() {
            break;
        }
        if rr_type == 1 && rr_class == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        offset = rdata_end;
    }
    ips
}

/// Queries alternate public recursive DNS resolvers (`1.1.1.1:53` and
/// `8.8.8.8:53`) for IPv4 `A` records. Fails open with an empty `Vec` on error.
#[must_use]
pub fn query_alternate_ipv4s(host: &str) -> Vec<Ipv4Addr> {
    static DNS_TXID: AtomicU16 = AtomicU16::new(0x4144);
    let resolvers: [&str; 2] = ["1.1.1.1:53", "8.8.8.8:53"];
    let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = socket.set_write_timeout(Some(Duration::from_millis(500)));

    let mut ips = Vec::new();
    let mut recv_buf = [0u8; 512];
    for addr in resolvers {
        let Ok(server_addr) = addr.parse::<std::net::SocketAddr>() else {
            continue;
        };
        let txid = DNS_TXID.fetch_add(1, Ordering::Relaxed);
        let Some(query) = build_dns_a_query(host, txid) else {
            return Vec::new();
        };
        if socket.send_to(&query, server_addr).is_err() {
            continue;
        }
        if let Ok((n, src)) = socket.recv_from(&mut recv_buf) {
            if src != server_addr {
                continue;
            }
            for ip in parse_dns_a_response(&recv_buf[..n], txid) {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

fn skip_json_ws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\r' | b'\n') {
        idx += 1;
    }
    idx
}

fn find_json_field_value_start(obj: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    let bytes = obj.as_bytes();
    let mut search_from = 0;
    while let Some(rel) = obj[search_from..].find(&needle) {
        let after_key = skip_json_ws(bytes, search_from + rel + needle.len());
        if bytes.get(after_key) == Some(&b':') {
            return Some(skip_json_ws(bytes, after_key + 1));
        }
        search_from += rel + needle.len();
    }
    None
}

fn json_object_has_a_record_type(obj: &str) -> bool {
    let Some(start) = find_json_field_value_start(obj, "type") else {
        return false;
    };
    let bytes = obj.as_bytes();
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    if &bytes[start..end] != b"1" {
        return false;
    }
    let after = skip_json_ws(bytes, end);
    after == bytes.len() || matches!(bytes[after], b',' | b'}')
}

fn extract_json_string_field<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let start = find_json_field_value_start(obj, key)?;
    let bytes = obj.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let content_start = start + 1;
    let mut idx = content_start;
    while idx < bytes.len() {
        match bytes[idx] {
            b'\\' => idx = idx.saturating_add(2),
            b'"' => return obj.get(content_start..idx),
            _ => idx += 1,
        }
    }
    None
}

/// Parses IPv4 `A` records from an RFC 8484 JSON (`application/dns-json`)
/// response body (e.g. from `1.1.1.1` or `8.8.8.8`) without external crates.
#[must_use]
pub fn parse_doh_json_ipv4s(body: &str) -> Vec<Ipv4Addr> {
    let Some(answer_start) = find_json_field_value_start(body, "Answer") else {
        return Vec::new();
    };
    let bytes = body.as_bytes();
    if bytes.get(answer_start) != Some(&b'[') {
        return Vec::new();
    }

    let mut ips = Vec::new();
    let mut idx = answer_start + 1;
    let mut in_string = false;
    let mut escaped = false;
    let mut obj_start: Option<usize> = None;
    let mut obj_depth: usize = 0;

    while idx < bytes.len() {
        let b = bytes[idx];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            idx += 1;
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if obj_depth == 0 {
                    obj_start = Some(idx + 1);
                }
                obj_depth += 1;
            }
            b'}' => {
                if obj_depth > 0 {
                    obj_depth -= 1;
                    if obj_depth == 0 {
                        if let Some(start) = obj_start.take() {
                            if let Some(obj) = body.get(start..idx) {
                                if json_object_has_a_record_type(obj) {
                                    if let Some(data) = extract_json_string_field(obj, "data") {
                                        if let Ok(ip) = data.parse::<Ipv4Addr>() {
                                            if !ips.contains(&ip) {
                                                ips.push(ip);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            b']' if obj_depth == 0 => break,
            _ => {}
        }
        idx += 1;
    }

    ips
}

/// Queries DNS-over-HTTPS JSON endpoints (`1.1.1.1`, falling back to `8.8.8.8`)
/// via `/usr/bin/curl` for IPv4 `A` records. Fails open with an empty `Vec`.
#[must_use]
pub fn query_doh_ipv4s(host: &str) -> Vec<Ipv4Addr> {
    if !is_valid_hostname(host) {
        return Vec::new();
    }
    let endpoints = [
        format!("https://1.1.1.1/dns-query?name={host}&type=A"),
        format!("https://8.8.8.8/dns-query?name={host}&type=A"),
    ];
    for url in &endpoints {
        let Ok(output) = std::process::Command::new("/usr/bin/curl")
            .args([
                "-sS",
                "--noproxy",
                "*",
                "--max-time",
                "3",
                "-H",
                "Accept: application/dns-json",
                url,
            ])
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let Ok(body) = std::str::from_utf8(&output.stdout) else {
            continue;
        };
        let ips = parse_doh_json_ipv4s(body);
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

pub const HOSTS_PIN_BEGIN: &str = "# BEGIN AdaptiveDPI";
pub const HOSTS_PIN_END: &str = "# END AdaptiveDPI";
pub const DEFAULT_HOSTS_PIN_DOMAINS: [&str; 2] = ["tr.rbxcdn.com", "yt3.ggpht.com"];

/// Strips the `# BEGIN AdaptiveDPI` .. `# END AdaptiveDPI` block from an
/// `/etc/hosts` string, removing a single blank separator line immediately
/// preceding the block if present. Fails safely if a begin marker has no
/// matching end marker.
pub fn strip_hosts_pin_block(content: &str) -> Result<String, &'static str> {
    let trailing_newline = content.ends_with('\n');
    let mut kept: Vec<&str> = Vec::new();
    let mut in_block = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if in_block {
            if trimmed == HOSTS_PIN_END {
                in_block = false;
            }
            continue;
        }
        if trimmed == HOSTS_PIN_BEGIN {
            if kept.last().is_some_and(|prev| prev.trim().is_empty()) {
                kept.pop();
            }
            in_block = true;
            continue;
        }
        kept.push(line);
    }

    if in_block {
        return Err("unterminated AdaptiveDPI hosts block");
    }

    let mut out = kept.join("\n");
    if trailing_newline && !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

/// Inserts or replaces the `# BEGIN AdaptiveDPI` .. `# END AdaptiveDPI` block
/// in an `/etc/hosts` string. When `entries` is empty, returns the stripped
/// content unchanged.
pub fn upsert_hosts_pin_block(
    content: &str,
    entries: &[(Ipv4Addr, &str)],
) -> Result<String, &'static str> {
    let mut out = strip_hosts_pin_block(content)?;
    if entries.is_empty() {
        return Ok(out);
    }
    for &(_, host) in entries {
        if !is_valid_hostname(host) {
            return Err("invalid hosts pin hostname");
        }
    }
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str(HOSTS_PIN_BEGIN);
    out.push('\n');
    for &(ip, host) in entries {
        out.push_str(&format!("{ip} {host}\n"));
    }
    out.push_str(HOSTS_PIN_END);
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_tcp_synack(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&[192, 0, 2, 10]);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt
    }

    #[test]
    fn synack_table_record_take_expiry_and_cap() {
        let mut table = SynAckTable::new();
        assert!(table.is_empty());

        let remote_ip = Ipv4Addr::new(203, 0, 113, 7);
        let t0 = Duration::from_secs(1);

        // Non-SYN+ACK (pure ACK) ignored.
        let pure_ack = build_ipv4_tcp_synack(remote_ip, 443, 50000, 10, 20, 0x10);
        assert!(!table.record_from_ipv4(&pure_ack, t0));
        assert!(table.is_empty());

        // Valid SYN+ACK recorded and taken.
        let syn_ack = build_ipv4_tcp_synack(remote_ip, 443, 50000, u32::MAX, 4242, 0x12);
        assert!(table.record_from_ipv4(&syn_ack, t0));
        assert_eq!(table.len(), 1);
        let key = SynAckKey {
            local_port: 50000,
            remote_ip,
            remote_port: 443,
        };
        let got = table.take(key, t0 + Duration::from_secs(5)).unwrap();
        assert_eq!(got.our_seq, 4242);
        assert_eq!(got.their_ack, 0);
        assert_eq!(got.synack_ttl, 64);
        assert!(table.is_empty());

        // Custom TTL is preserved.
        let mut syn_ack_ttl57 = syn_ack.clone();
        syn_ack_ttl57[8] = 57;
        assert!(table.record_from_ipv4(&syn_ack_ttl57, t0));
        let got_ttl = table.take(key, t0 + Duration::from_secs(1)).unwrap();
        assert_eq!(got_ttl.synack_ttl, 57);

        // Expired entry returns None.
        assert!(table.record_from_ipv4(&syn_ack, t0));
        assert!(table.take(key, t0 + SYNACK_TTL).is_none());

        // Cap enforcement evicts oldest when full.
        for i in 0..MAX_SYNACK_ENTRIES {
            let p = build_ipv4_tcp_synack(remote_ip, 443, (10_000 + i) as u16, 1, 2, 0x12);
            assert!(table.record_from_ipv4(&p, t0 + Duration::from_millis(i as u64)));
        }
        assert_eq!(table.len(), MAX_SYNACK_ENTRIES);
        let overflow = build_ipv4_tcp_synack(remote_ip, 443, 60_000, 1, 2, 0x12);
        assert!(table.record_from_ipv4(&overflow, t0 + Duration::from_secs(10)));
        assert_eq!(table.len(), MAX_SYNACK_ENTRIES);
        let evicted = SynAckKey {
            local_port: 10_000,
            remote_ip,
            remote_port: 443,
        };
        assert!(table.take(evicted, t0 + Duration::from_secs(10)).is_none());
    }

    #[test]
    fn parse_connect_request_valid_and_invalid() {
        assert_eq!(
            parse_connect_request(
                b"CONNECT Example.COM:443 HTTP/1.1\r\nHost: Example.COM:443\r\n\r\n"
            ),
            Some(("example.com".to_owned(), 443))
        );
        assert_eq!(
            parse_connect_request(b"CONNECT sub-1.example.net:8443 HTTP/1.0\n\n"),
            Some(("sub-1.example.net".to_owned(), 8443))
        );
        for bad in [
            &b"GET http://example.com/ HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT :443 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT example.com:0 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT example.com:notaport HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT -bad.com:443 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT a..b.com:443 HTTP/1.1\r\n\r\n"[..],
            &b"CONNECT example.com:443 HTTP/2.0\r\n\r\n"[..],
            &b"CONNECT example.com:443 HTTP/1.1 extra\r\n\r\n"[..],
        ] {
            assert_eq!(parse_connect_request(bad), None, "expected rejection");
        }
        let oversized = vec![b'a'; MAX_CONNECT_HEADER_BYTES + 1];
        assert_eq!(parse_connect_request(&oversized), None);
    }

    #[test]
    fn split_client_hello_for_stream_splits_tls_at_6() {
        let hello = [0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04];
        let (p1, p2) = split_client_hello_for_stream(&hello);
        assert_eq!(p1, &hello[..6]);
        assert_eq!(p2, &hello[6..]);

        let short_tls = [0x16, 0x03, 0x01, 0x00, 0x01, 0x01];
        assert_eq!(
            split_client_hello_for_stream(&short_tls),
            (&short_tls[..], &[][..])
        );

        let http = b"GET / HTTP/1.1";
        assert_eq!(split_client_hello_for_stream(http), (&http[..], &[][..]));
    }

    #[test]
    fn compute_auto_ttl_matches_expected_hops() {
        assert_eq!(compute_auto_ttl(57, 2, 2, 12), 5);
        assert_eq!(compute_auto_ttl(52, 2, 2, 12), 10);
        assert_eq!(compute_auto_ttl(63, 2, 2, 12), 2);
        assert_eq!(compute_auto_ttl(120, 2, 2, 12), 6);
    }

    #[test]
    fn split_tls_record_at_midsld_splits_sni_into_two_valid_tls_records() {
        let sni = b"discord.com";
        let list_len = (1 + 2 + sni.len()) as u16;
        let ext_len = 2 + list_len;
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let hs_len = body.len();
        let record_len = (4 + hs_len) as u16;
        let mut hello = Vec::with_capacity(5 + 4 + hs_len);
        hello.extend_from_slice(&[0x16, 0x03, 0x01]);
        hello.extend_from_slice(&record_len.to_be_bytes());
        hello.push(0x01);
        hello.push(((hs_len >> 16) & 0xff) as u8);
        hello.push(((hs_len >> 8) & 0xff) as u8);
        hello.push((hs_len & 0xff) as u8);
        hello.extend_from_slice(&body);

        let (rec1, rec2) = split_tls_record_at_midsld(&hello);
        assert_eq!(&rec1[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(&rec2[..3], &[0x16, 0x03, 0x01]);
        let r1_len = usize::from(u16::from_be_bytes([rec1[3], rec1[4]]));
        let r2_len = usize::from(u16::from_be_bytes([rec2[3], rec2[4]]));
        assert_eq!(rec1.len(), 5 + r1_len);
        assert_eq!(rec2.len(), 5 + r2_len);
        assert!(!rec1.windows(sni.len()).any(|w| w == sni));
        assert!(!rec2.windows(sni.len()).any(|w| w == sni));

        let mut reassembled = Vec::with_capacity(r1_len + r2_len);
        reassembled.extend_from_slice(&rec1[5..]);
        reassembled.extend_from_slice(&rec2[5..]);
        assert_eq!(reassembled, &hello[5..]);
    }

    #[test]
    fn split_tcp_at_sni_and_midsld_produces_three_pure_slices() {
        let sni = b"discord.com";
        let list_len = (1 + 2 + sni.len()) as u16;
        let ext_len = 2 + list_len;
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0u16.to_be_bytes());
        sni_ext.extend_from_slice(&ext_len.to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let hs_len = body.len();
        let record_len = (4 + hs_len) as u16;
        let mut hello = Vec::with_capacity(5 + 4 + hs_len);
        hello.extend_from_slice(&[0x16, 0x03, 0x01]);
        hello.extend_from_slice(&record_len.to_be_bytes());
        hello.push(0x01);
        hello.push(((hs_len >> 16) & 0xff) as u8);
        hello.push(((hs_len >> 8) & 0xff) as u8);
        hello.push((hs_len & 0xff) as u8);
        hello.extend_from_slice(&body);

        let slices = split_tcp_at_sni_and_midsld(&hello);
        assert_eq!(slices.len(), 3);
        let mut joined = Vec::new();
        for s in &slices {
            assert!(!s.windows(sni.len()).any(|w| w == sni));
            joined.extend_from_slice(s);
        }
        assert_eq!(joined, hello);
    }

    #[test]
    fn synack_table_extracts_rfc7323_timestamp_option() {
        let remote_ip = Ipv4Addr::new(203, 0, 113, 7);
        let mut pkt = vec![0u8; 52]; // 20 IP + 32 TCP (12 bytes options)
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&52u16.to_be_bytes());
        pkt[8] = 54;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&remote_ip.octets());
        pkt[16..20].copy_from_slice(&[192, 0, 2, 10]);
        pkt[20..22].copy_from_slice(&443u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&51000u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&100u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&200u32.to_be_bytes());
        pkt[32] = 0x80; // data offset = 8 (32 bytes)
        pkt[33] = 0x12; // SYN+ACK
                        // Options: NOP, NOP, TS (kind=8, len=10, tsval=123456, tsecr=654321)
        pkt[40..44].copy_from_slice(&[1, 1, 8, 10]);
        pkt[44..48].copy_from_slice(&123_456u32.to_be_bytes());
        pkt[48..52].copy_from_slice(&654_321u32.to_be_bytes());

        let mut table = SynAckTable::new();
        assert!(table.record_from_ipv4(&pkt, Duration::from_secs(1)));
        let key = SynAckKey {
            local_port: 51000,
            remote_ip,
            remote_port: 443,
        };
        let got = table.take(key, Duration::from_secs(2)).unwrap();
        assert_eq!(got.synack_ts, Some((123_456, 654_321)));
    }

    #[test]
    fn parse_socks5_greeting_valid_and_invalid() {
        assert_eq!(parse_socks5_greeting(&[5, 1, 0]), Some(true));
        assert_eq!(parse_socks5_greeting(&[5, 2, 2, 0]), Some(true));
        assert_eq!(parse_socks5_greeting(&[5, 2, 1, 2]), Some(false));
        for bad in [
            &[][..],
            &[5][..],
            &[4, 1, 0][..],
            &[5, 0][..],
            &[5, 2, 0][..],
        ] {
            assert_eq!(parse_socks5_greeting(bad), None);
        }
    }

    #[test]
    fn parse_socks5_connect_ipv4_domain_and_rejects() {
        let ipv4_req = [5, 1, 0, 1, 203, 0, 113, 7, 0x01, 0xbb];
        assert_eq!(
            parse_socks5_connect(&ipv4_req),
            Some(("203.0.113.7".to_owned(), 443))
        );

        let domain = b"Example.COM";
        let mut dom_req = vec![5, 1, 0, 3, domain.len() as u8];
        dom_req.extend_from_slice(domain);
        dom_req.extend_from_slice(&8443u16.to_be_bytes());
        assert_eq!(
            parse_socks5_connect(&dom_req),
            Some(("example.com".to_owned(), 8443))
        );

        // Reject IPv6, port 0, bad cmd/ver/rsv, truncated, invalid hostname.
        assert_eq!(
            parse_socks5_connect(&[
                5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 187
            ]),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[5, 1, 0, 1, 203, 0, 113, 7, 0, 0]),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[5, 2, 0, 1, 203, 0, 113, 7, 1, 187]),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[4, 1, 0, 1, 203, 0, 113, 7, 1, 187]),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[5, 1, 1, 1, 203, 0, 113, 7, 1, 187]),
            None
        );
        assert_eq!(parse_socks5_connect(&[5, 1, 0, 1, 203, 0, 113]), None);
        assert_eq!(parse_socks5_connect(&[5, 1, 0, 3, 0, 1, 187]), None);
        assert_eq!(
            parse_socks5_connect(&[5, 1, 0, 3, 5, b'a', b'.', b'.', b'b', b'c', 1, 187]),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[5, 1, 0, 3, 4, b'-', b'a', b'.', b'b', 1, 187]),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[5, 1, 0, 3, 3, b'a', b'b', b'c', 0, 0]),
            None
        );
        assert_eq!(
            parse_socks5_connect(&[5, 1, 0, 3, 4, b'a', b'b', b'c', b'd', 1]),
            None
        );
    }

    #[test]
    fn dns_a_query_and_response_parse_compressed_a_records() {
        let txid = 0x1234;
        let query = build_dns_a_query("x.com", txid).expect("valid query");
        assert_eq!(&query[..2], &txid.to_be_bytes());
        assert_eq!(&query[2..4], &0x0100u16.to_be_bytes()); // RD=1
        assert_eq!(&query[4..6], &1u16.to_be_bytes()); // QDCOUNT=1
        assert_eq!(&query[12..19], b"\x01x\x03com\x00");
        assert_eq!(&query[19..23], &[0, 1, 0, 1]); // A IN

        // Reject invalid hostnames and >63-byte labels.
        assert!(build_dns_a_query("", txid).is_none());
        let long_label = format!("{}.com", "a".repeat(64));
        assert!(build_dns_a_query(&long_label, txid).is_none());

        // Build response with two compressed A records (0xC0 0x0C) and one duplicate.
        let mut resp = Vec::new();
        resp.extend_from_slice(&txid.to_be_bytes());
        resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&3u16.to_be_bytes()); // ANCOUNT=3
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        resp.extend_from_slice(&query[12..]); // Echo question section at offset 12

        for ip in [[172, 66, 0, 227], [162, 159, 140, 229], [172, 66, 0, 227]] {
            resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
            resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
            resp.extend_from_slice(&ip);
        }

        assert_eq!(
            parse_dns_a_response(&resp, txid),
            vec![
                Ipv4Addr::new(172, 66, 0, 227),
                Ipv4Addr::new(162, 159, 140, 229),
            ]
        );
        // Reject mismatched txid and truncated packet.
        assert!(parse_dns_a_response(&resp, txid + 1).is_empty());
        assert!(parse_dns_a_response(&resp[..10], txid).is_empty());
        assert!(parse_dns_a_response(&resp[..resp.len() - 2], txid).len() == 2);
        assert!(parse_dns_a_response(&resp[..20], txid).is_empty());
    }

    #[test]
    fn dns_pinned_host_matches_expected_domains() {
        assert!(is_dns_pinned_host("tr.rbxcdn.com"));
        assert!(is_dns_pinned_host("t0.rbxcdn.com"));
        assert!(is_dns_pinned_host("TR.RBXCDN.COM."));
        assert!(is_dns_pinned_host("yt3.ggpht.com"));
        assert!(is_dns_pinned_host("instagram.com"));
        assert!(is_dns_pinned_host("www.instagram.com"));
        assert!(is_dns_pinned_host("scontent.cdninstagram.com"));
        assert!(is_dns_pinned_host("scontent.fbcdn.net"));
        assert!(is_dns_pinned_host("soundcloud.com"));
        assert!(is_dns_pinned_host("a-v2.sndcdn.com"));
        assert!(!is_dns_pinned_host("roblox.com"));
        assert!(!is_dns_pinned_host("rbxcdn.com"));
        assert!(!is_dns_pinned_host("evil-rbxcdn.com"));
        assert!(!is_dns_pinned_host("notinstagram.com"));
        assert!(!is_dns_pinned_host("fakesoundcloud.com"));
        assert!(!is_dns_pinned_host("example.com"));
    }

    #[test]
    fn parse_connect_resolved_ip_handles_valid_case_invalid_missing_and_blank_line() {
        let req = b"CONNECT tr.rbxcdn.com:443 HTTP/1.1\r\nHost: tr.rbxcdn.com:443\r\nX-AdaptiveDPI-Resolved-IP: 18.172.170.93\r\n\r\n";
        assert_eq!(
            parse_connect_resolved_ip(req),
            Some(Ipv4Addr::new(18, 172, 170, 93))
        );

        let mixed_case =
            b"CONNECT yt3.ggpht.com:443 HTTP/1.1\nx-ADAPTIVEDPI-resolved-ip:  142.250.74.206 \n\n";
        assert_eq!(
            parse_connect_resolved_ip(mixed_case),
            Some(Ipv4Addr::new(142, 250, 74, 206))
        );

        let invalid =
            b"CONNECT tr.rbxcdn.com:443 HTTP/1.1\r\nX-AdaptiveDPI-Resolved-IP: not-an-ip\r\n\r\n";
        assert_eq!(parse_connect_resolved_ip(invalid), None);

        let missing = b"CONNECT tr.rbxcdn.com:443 HTTP/1.1\r\nHost: tr.rbxcdn.com:443\r\n\r\n";
        assert_eq!(parse_connect_resolved_ip(missing), None);

        let after_blank = b"CONNECT tr.rbxcdn.com:443 HTTP/1.1\r\nHost: tr.rbxcdn.com:443\r\n\r\nX-AdaptiveDPI-Resolved-IP: 18.172.170.93\r\n";
        assert_eq!(parse_connect_resolved_ip(after_blank), None);
    }

    #[test]
    fn parse_doh_json_ipv4s_handles_cloudflare_google_cname_dedup_and_malformed() {
        let cloudflare = r#"{"Status":0,"Answer":[{"name":"tr.rbxcdn.com","type":1,"TTL":60,"data":"18.172.170.93"},{"name":"tr.rbxcdn.com","type":1,"TTL":60,"data":"18.172.170.94"}]}"#;
        assert_eq!(
            parse_doh_json_ipv4s(cloudflare),
            vec![
                Ipv4Addr::new(18, 172, 170, 93),
                Ipv4Addr::new(18, 172, 170, 94),
            ]
        );

        let google = r#"{
            "Status": 0,
            "Answer": [
                { "name": "tr.rbxcdn.com.", "type": 5, "TTL": 300, "data": "d1.cloudfront.net." },
                { "name": "d1.cloudfront.net.", "type": 1, "TTL": 60, "data": "18.172.170.93" },
                { "name": "d1.cloudfront.net.", "type": 1, "TTL": 60, "data": "18.172.170.93" },
                { "name": "d1.cloudfront.net.", "type": 1, "TTL": 60, "data": "not-an-ip" },
                { "name": "d1.cloudfront.net.", "type": 16, "TTL": 60, "data": "1.2.3.4" },
                { "name": "d1.cloudfront.net.", "type": 1, "TTL": 60, "data": "142.250.74.206" }
            ]
        }"#;
        assert_eq!(
            parse_doh_json_ipv4s(google),
            vec![
                Ipv4Addr::new(18, 172, 170, 93),
                Ipv4Addr::new(142, 250, 74, 206),
            ]
        );

        assert!(parse_doh_json_ipv4s("").is_empty());
        assert!(parse_doh_json_ipv4s("{}").is_empty());
        assert!(parse_doh_json_ipv4s(r#"{"Answer": "not-an-array"}"#).is_empty());
        assert!(parse_doh_json_ipv4s(r#"{"Answer": [{"type": 1, "data": "1.2.3.4""#).is_empty());
        assert!(
            parse_doh_json_ipv4s(r#"{"Answer": [{"type": 5, "data": "alias.example."}]}"#)
                .is_empty()
        );
    }

    #[test]
    fn hosts_pin_block_insert_update_strip_and_unterminated_error() {
        let base = "##\n# Host Database\n127.0.0.1\tlocalhost\n::1\tlocalhost\n";
        let entries_v1 = [
            (Ipv4Addr::new(18, 172, 170, 93), "tr.rbxcdn.com"),
            (Ipv4Addr::new(142, 250, 74, 206), "yt3.ggpht.com"),
        ];

        let inserted = upsert_hosts_pin_block(base, &entries_v1).unwrap();
        assert_eq!(
            inserted,
            "##\n# Host Database\n127.0.0.1\tlocalhost\n::1\tlocalhost\n\n# BEGIN AdaptiveDPI\n18.172.170.93 tr.rbxcdn.com\n142.250.74.206 yt3.ggpht.com\n# END AdaptiveDPI\n"
        );

        let entries_v2 = [(Ipv4Addr::new(1, 2, 3, 4), "tr.rbxcdn.com")];
        let updated = upsert_hosts_pin_block(&inserted, &entries_v2).unwrap();
        assert_eq!(
            updated,
            "##\n# Host Database\n127.0.0.1\tlocalhost\n::1\tlocalhost\n\n# BEGIN AdaptiveDPI\n1.2.3.4 tr.rbxcdn.com\n# END AdaptiveDPI\n"
        );

        let stripped = strip_hosts_pin_block(&updated).unwrap();
        assert_eq!(stripped, base);

        let emptied = upsert_hosts_pin_block(&updated, &[]).unwrap();
        assert_eq!(emptied, base);

        let bad_host = [(Ipv4Addr::new(1, 2, 3, 4), "bad host/name")];
        assert_eq!(
            upsert_hosts_pin_block(base, &bad_host),
            Err("invalid hosts pin hostname")
        );

        let unterminated = format!("{base}\n{HOSTS_PIN_BEGIN}\n1.2.3.4 tr.rbxcdn.com\n");
        assert_eq!(
            strip_hosts_pin_block(&unterminated),
            Err("unterminated AdaptiveDPI hosts block")
        );
    }
}
