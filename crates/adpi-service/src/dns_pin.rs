//! Opt-in hosts pin driven by the same DoH resolver the diagnostics use.
//!
//! Some providers answer a CDN name with their own caching node, which then
//! presents a certificate for the provider. The client cannot repair that by
//! packet shaping: the connection already goes to the wrong address. The only
//! place the hijack is visible is the resolver answer, so this module compares
//! the system answer with DoH for every configured name and pins only the names
//! that differ. A matching name is left alone, because pinning a working answer
//! would drop the provider's own CDN rotation for no benefit.
//!
//! Every failure is fail-open. An unreachable DoH endpoint leaves the previous
//! block untouched and never stops the service; the packet path is unrelated to
//! this module.
//!
//! [`apply`] runs once when the service starts, [`clear`] when it stops, so a
//! stopped service leaves the hosts file as it found it.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::time::Duration;

use adpi_config::DnsPinConfig;
use adpi_win::doh;
use adpi_win::hosts_pin::{self, HostPin};

/// Time budget for one DoH lookup during service start.
pub const DOH_TIMEOUT: Duration = Duration::from_secs(5);

/// Summary of one pin pass, written to the service log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinOutcome {
    /// Names checked against DoH.
    pub checked: usize,
    /// Names pinned because the system answer shared no address with DoH.
    pub pinned: usize,
    /// Names whose DoH lookup failed; a later attempt may still pin them.
    pub failed: usize,
    /// Whether the hosts file content changed.
    pub changed: bool,
}

/// Applies the configured pins, clearing the block when the section is off.
///
/// # Errors
///
/// Returns the hosts file error; the caller logs it and keeps running.
pub fn apply(config: &DnsPinConfig) -> Result<PinOutcome, hosts_pin::HostsPinError> {
    let mut pins = Vec::new();
    let mut checked = 0;
    let mut failed = 0;
    if config.enabled {
        for host in &config.hosts {
            checked += 1;
            match pin_for(host) {
                Ok(Some(pin)) => pins.push(pin),
                Ok(None) => {}
                Err(()) => failed += 1,
            }
        }
    }
    let changed = hosts_pin::apply(&pins)?;
    Ok(PinOutcome {
        checked,
        pinned: pins.len(),
        failed,
        changed,
    })
}

/// Removes the managed block from the system hosts file.
///
/// # Errors
///
/// Returns the hosts file error; the caller logs it and keeps running.
pub fn clear() -> Result<bool, hosts_pin::HostsPinError> {
    hosts_pin::clear()
}

/// Resolves `host` through DoH and pins it only when the system answer shares
/// no address with the DoH answer.
///
/// `Ok(None)` means "checked, no hijack"; `Err(())` means the check could not
/// run and the caller may retry.
fn pin_for(host: &str) -> Result<Option<HostPin>, ()> {
    let answer = doh::query_a(host, DOH_TIMEOUT).map_err(|_| ())?;
    if answer.status != 0 || answer.addresses.is_empty() {
        return Err(());
    }
    let system = resolve_system(host);
    if shares_address(&system, &answer.addresses) {
        return Ok(None);
    }
    let address = *answer.addresses.first().ok_or(())?;
    HostPin::new(host, address).map(Some).map_err(|_| ())
}

/// Returns true when the two answer sets share at least one address.
fn shares_address(system: &[Ipv4Addr], doh: &[Ipv4Addr]) -> bool {
    system.iter().any(|address| doh.contains(address))
}

/// Returns the IPv4 addresses the system resolver reports for `host`.
fn resolve_system(host: &str) -> Vec<Ipv4Addr> {
    let Ok(addresses) = (host, 0_u16).to_socket_addrs() else {
        return Vec::new();
    };
    addresses
        .filter_map(|address| match address.ip() {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_answers_never_pin() {
        // The comparison itself is covered by the hosts block tests; this keeps
        // the "no mismatch, no pin" contract explicit and offline.
        let system = [Ipv4Addr::new(142, 250, 1, 1)];
        let doh = [Ipv4Addr::new(142, 250, 1, 1), Ipv4Addr::new(142, 250, 1, 2)];
        assert!(shares_address(&system, &doh));
    }

    #[test]
    #[ignore = "live network probe: needs DoH and the system resolver"]
    fn live_probe_pins_a_hijacked_name() {
        let system = resolve_system("yt3.ggpht.com");
        let pin = pin_for("yt3.ggpht.com").expect("DoH must answer");
        eprintln!("system={system:?} pin={pin:?}");
        assert!(pin.is_some(), "the hijacked name must be pinned");
    }

    #[test]
    fn disjoint_answers_pin() {
        let system = [Ipv4Addr::new(188, 186, 154, 79)];
        let doh = [Ipv4Addr::new(74, 125, 131, 198)];
        assert!(!shares_address(&system, &doh));
    }
}
