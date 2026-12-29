//! Strict CIDR allowlist/denylist and VPN coexistence guards for Tier 1
//! (`utun` + `IP_HDRINCL`).
//!
//! Hard invariants:
//! - Never install `0.0.0.0/0` or any prefix shorter than `/8`.
//! - Never capture LAN (RFC1918), CGNAT/Tailscale (`100.64.0.0/10`), loopback,
//!   link-local, multicast, reserved, or active DNS server IPs.
//! - Auto-yield (refuse to start) if the default route already lives on a
//!   `utun*` interface (Happ, WireGuard, Tailscale, etc.).

use std::net::Ipv4Addr;

use adpi_model::Ipv4Cidr;

/// Hard maximum number of scoped routes allowed in one Tier 1 session.
pub const MAX_SCOPED_ROUTES: usize = 256;

/// Default P2P addresses for the ephemeral `utunX` interface (RFC 2544 benchmark range).
pub const UTUN_LOCAL_IP: &str = "198.18.250.1";
/// Peer P2P address for the ephemeral `utunX` interface.
pub const UTUN_PEER_IP: &str = "198.18.250.2";

/// Check whether two IPv4 CIDRs overlap.
#[must_use]
pub fn cidrs_overlap(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    let min_prefix = a.prefix().min(b.prefix());
    if min_prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - min_prefix);
    (a.network() & mask) == (b.network() & mask)
}

/// Protected prefixes that Tier 1 MUST NEVER route into `utunX`.
#[must_use]
pub fn protected_cidrs() -> Vec<(&'static str, Ipv4Cidr)> {
    const SPECS: &[(&str, &str)] = &[
        ("unspecified", "0.0.0.0/8"),
        ("rfc1918_10", "10.0.0.0/8"),
        ("cgnat_tailscale", "100.64.0.0/10"),
        ("loopback", "127.0.0.0/8"),
        ("link_local", "169.254.0.0/16"),
        ("rfc1918_172", "172.16.0.0/12"),
        ("rfc1918_192", "192.168.0.0/16"),
        ("multicast", "224.0.0.0/4"),
        ("reserved", "240.0.0.0/4"),
    ];
    SPECS
        .iter()
        .filter_map(|(name, raw)| Ipv4Cidr::parse(raw).ok().map(|cidr| (*name, cidr)))
        .collect()
}

/// Validate a single candidate CIDR for scoped `utunX` routing.
///
/// # Errors
///
/// Returns an explanatory error if the prefix is too broad, overlaps a
/// protected network, or contains any active DNS server IP.
pub fn validate_scoped_cidr(cidr: Ipv4Cidr, active_dns: &[Ipv4Addr]) -> Result<(), String> {
    if cidr.prefix() < 8 {
        return Err(format!(
            "refusing broad CIDR {cidr}: prefix /{} is shorter than /8",
            cidr.prefix()
        ));
    }
    for (name, blocked) in protected_cidrs() {
        if cidrs_overlap(cidr, blocked) {
            return Err(format!(
                "refusing CIDR {cidr}: overlaps protected range {name} ({blocked})"
            ));
        }
    }
    for &dns in active_dns {
        if cidr.contains(dns) {
            return Err(format!(
                "refusing CIDR {cidr}: contains active DNS server {dns}"
            ));
        }
    }
    Ok(())
}

/// Validate and filter a list of candidate CIDRs, enforcing [`MAX_SCOPED_ROUTES`].
///
/// # Errors
///
/// Returns an error if the list exceeds [`MAX_SCOPED_ROUTES`] or contains any
/// unsafe CIDR.
pub fn validate_route_set(
    cidrs: &[Ipv4Cidr],
    active_dns: &[Ipv4Addr],
) -> Result<Vec<Ipv4Cidr>, String> {
    if cidrs.len() > MAX_SCOPED_ROUTES {
        return Err(format!(
            "too many scoped routes: {} exceeds limit {MAX_SCOPED_ROUTES}",
            cidrs.len()
        ));
    }
    let mut out = Vec::with_capacity(cidrs.len());
    for &cidr in cidrs {
        validate_scoped_cidr(cidr, active_dns)?;
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    Ok(out)
}

/// Refuse to activate Tier 1 if another VPN/tunnel (`utun*`, `ppp*`, `ipsec*`)
/// already owns the default route (auto-yield / no fake-packet leak outside VPN).
///
/// # Errors
///
/// Returns an explanatory error if `default_if` is empty or looks like a tunnel.
pub fn check_vpn_coexistence(default_if: &str) -> Result<(), String> {
    let trimmed = default_if.trim();
    if trimmed.is_empty() {
        return Err("cannot determine active default interface".into());
    }
    for prefix in ["utun", "ppp", "ipsec", "wg"] {
        if trimmed.starts_with(prefix) {
            return Err(format!(
                "active default route is on tunnel interface '{trimmed}'; Tier 1 auto-yields to avoid VPN conflict or fake-packet leaks"
            ));
        }
    }
    Ok(())
}
