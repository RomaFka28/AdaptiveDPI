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
//! [`apply`] runs when the service starts and, when the section asks for a
//! re-check interval, repeats while the service runs; [`clear`] runs when it
//! stops, so a stopped service leaves the hosts file as it found it.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use adpi_config::{DnsPinConfig, DomainRule, RuleAction, DNS_PIN_MAX_HOSTS};
use adpi_model::DomainName;
use adpi_win::doh;
use adpi_win::hosts_pin::{self, HostPin};

/// Retry delays after a failed pass, so a filtered DoH endpoint or a stalled
/// resolver recovers without a restart.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(45)];

/// Delays between hosts-pin passes while the service runs.
///
/// The first pass runs immediately. After a failed pass the thread retries
/// after 10 s and 45 s; after a successful pass it either stops (one-shot
/// mode, interval zero) or waits for the configured interval, so the block
/// follows CDN rotation and a transient failure heals on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassSchedule {
    refresh: Option<Duration>,
    retries: usize,
}

impl PassSchedule {
    /// Builds the schedule for a configured re-check interval.
    #[must_use]
    pub fn new(refresh_seconds: u32) -> Self {
        Self {
            refresh: (refresh_seconds > 0).then(|| Duration::from_secs(u64::from(refresh_seconds))),
            retries: 0,
        }
    }

    /// Returns the delay before the next pass, or None when the thread is
    /// done. The failed argument is the number of names whose lookup failed in
    /// the pass that just finished.
    pub fn next_delay(&mut self, failed: usize) -> Option<Duration> {
        if failed > 0 {
            if let Some(delay) = RETRY_DELAYS.get(self.retries) {
                self.retries += 1;
                return Some(*delay);
            }
        }
        self.retries = 0;
        self.refresh
    }
}

/// Time budget for one DoH lookup.
pub const DOH_TIMEOUT: Duration = Duration::from_secs(5);
/// Time budget for the system resolver, which has no timeout of its own.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
/// Time budget for the certificate probe of one pinned name.
///
/// WinHTTP applies it per phase (resolve, connect, send, receive), so one
/// probe can take up to four times longer: 8 s. That stays below the 15 s
/// service wait, and the stop path waits for at most one in-flight probe
/// because cancellation is checked between names.
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(2);

/// Summary of one pin pass, written to the service log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinOutcome {
    /// Names examined in the pass: DoH lookups plus explicit mappings.
    pub checked: usize,
    /// Names that got a pin: a DoH answer that differed from the system one,
    /// a name the block already pinned (DoH decided), or an explicit static
    /// mapping.
    pub pinned: usize,
    /// Names without a usable pin: a failed DoH lookup, or a pin removed
    /// again because its certificate probe failed. A later attempt retries.
    pub failed: usize,
    /// Whether the hosts file content changed.
    pub changed: bool,
    /// Set when the pass stopped before every configured name was checked.
    ///
    /// A cancelled pass is not a result: callers must not publish it as the
    /// last completed pass, and its partial counts mean nothing.
    pub cancelled: bool,
}

/// Applies the configured pins, clearing the block when the section is off.
///
/// A failed lookup never rewrites the file. The block already on disk is the
/// last known-good mapping, so a transient DoH failure keeps it instead of
/// dropping the user back to the hijacked answer; the caller retries later.
///
/// # Errors
///
/// Returns the hosts file error; the caller logs it and keeps running.
pub fn apply(
    config: &DnsPinConfig,
    cancelled: &dyn Fn() -> bool,
) -> Result<PinOutcome, hosts_pin::HostsPinError> {
    apply_at(
        config,
        &hosts_pin::system_hosts_path(),
        &pin_for,
        &probe_pin,
        cancelled,
    )
}

/// Applies the configuration to one hosts file with an injectable resolver.
///
/// Production calls it with the system file and the real DoH lookup; tests use
/// a temporary file so the fail-open rule is checked without network access.
/// Resolver seam: returns pins for one name; `keep` says the block already
/// pins that name.
type Resolver<'a> = dyn Fn(&str, bool) -> Result<Vec<HostPin>, ()> + 'a;

/// Certificate seam: true when the name answers with a certificate for
/// itself through the block that was just written.
type Verifier<'a> = dyn Fn(&str) -> bool + 'a;

fn apply_at(
    config: &DnsPinConfig,
    path: &Path,
    resolve: &Resolver<'_>,
    verify: &Verifier<'_>,
    cancelled: &dyn Fn() -> bool,
) -> Result<PinOutcome, hosts_pin::HostsPinError> {
    // A name the block already pins answers with that mapping, so the system
    // resolver would confirm our own write. The flag tells the resolver to
    // trust DoH instead of treating that answer as clean.
    let existing: Vec<HostPin> = hosts_pin::read_pins(path).unwrap_or_default();
    let mut pins = Vec::new();
    let mut checked = 0;
    let mut pinned = 0;
    let mut failed = 0;
    if config.enabled {
        for host in &config.hosts {
            if config
                .static_hosts
                .keys()
                .any(|name| name.eq_ignore_ascii_case(host))
            {
                // Validation rejects the overlap; a direct caller still gets
                // the explicit mapping only, never two lines for one name.
                continue;
            }
            if cancelled() {
                return Ok(PinOutcome {
                    checked,
                    pinned: 0,
                    failed: 0,
                    changed: false,
                    cancelled: true,
                });
            }
            checked += 1;
            let keep = existing
                .iter()
                .any(|pin| pin.host.eq_ignore_ascii_case(host));
            match resolve(host, keep) {
                Ok(found) => {
                    if !found.is_empty() {
                        pinned += 1;
                    }
                    pins.extend(found);
                }
                Err(()) => failed += 1,
            }
        }
        if failed == 0 {
            // Explicit mappings bypass the DoH comparison: the operator states
            // the address on purpose. The certificate probe below still
            // applies to them. A failed DoH name skips them for this pass,
            // because the block is kept untouched as a whole.
            for (name, address) in &config.static_hosts {
                if cancelled() {
                    return Ok(PinOutcome {
                        checked,
                        pinned: 0,
                        failed: 0,
                        changed: false,
                        cancelled: true,
                    });
                }
                checked += 1;
                match HostPin::new(name, *address) {
                    Ok(pin) => {
                        pinned += 1;
                        pins.push(pin);
                    }
                    Err(_) => failed += 1,
                }
            }
        }
    }
    if failed > 0 || cancelled() {
        // Nothing is written: the block on disk is the last known-good
        // mapping, and a name that a successful lookup would have dropped
        // keeps its entry until the retry sees a clean answer.
        return Ok(PinOutcome {
            checked,
            pinned: 0,
            failed,
            changed: false,
            cancelled: cancelled(),
        });
    }
    let mut changed = hosts_pin::apply_at(path, &pins)?;
    // The block is on disk now, so the probe reaches the pinned address
    // through the system resolver. A name that cannot complete a certificate
    // handshake there is dropped again in the same pass: a pin that serves
    // nobody is worse than the hijacked answer it replaced.
    if config.verify && !pins.is_empty() {
        let mut verdicts: std::collections::BTreeMap<&str, bool> =
            std::collections::BTreeMap::new();
        for pin in &pins {
            if verdicts.contains_key(pin.host.as_str()) {
                continue;
            }
            if cancelled() {
                // The block is already written; the service is stopping and
                // clear() runs on stop, so unverified names are not a result.
                return Ok(PinOutcome {
                    checked,
                    pinned: 0,
                    failed,
                    changed,
                    cancelled: true,
                });
            }
            verdicts.insert(pin.host.as_str(), verify(&pin.host));
        }
        let dropped = verdicts.values().filter(|ok| !**ok).count();
        if dropped > 0 {
            let kept: Vec<HostPin> = pins
                .iter()
                .filter(|pin| verdicts[pin.host.as_str()])
                .cloned()
                .collect();
            failed += dropped;
            pinned = verdicts.values().filter(|ok| **ok).count();
            // If this second write fails the block keeps the unverified pin
            // until the next pass retries; the error is reported, not hidden.
            changed = hosts_pin::apply_at(path, &kept)? || changed;
        }
    }
    Ok(PinOutcome {
        checked,
        pinned,
        failed,
        changed,
        cancelled: false,
    })
}

/// Certificate probe used by production: the block already points the name
/// at the pinned address, so an HTTPS request through the system resolver
/// validates the certificate for that name.
fn probe_pin(host: &str) -> bool {
    adpi_win::doh::probe_tls(host, VERIFY_TIMEOUT)
}

/// Expands an auto section with the exact allowlist domains.
///
/// Wildcard and IPv4 rules are skipped: a hosts pin is a single name and the
/// block cannot express a suffix. Explicit names keep their order and come
/// first, duplicates are ignored case-insensitively, and the combined list
/// stays within the configured maximum.
#[must_use]
pub fn effective_config(config: &DnsPinConfig, rules: &[DomainRule]) -> DnsPinConfig {
    let mut effective = config.clone();
    if !config.auto {
        return effective;
    }
    // Mirror the candidate path in adpi-core: an exact or wildcard exclude
    // always wins, then an exact allow whose own exclusions keep it in the
    // exact map, and only otherwise the longest matching wildcard allow. The
    // longest wildcard is chosen before its exclusions apply, so a shorter one
    // is never a fallback.
    let policy_allows = |name: &str| {
        let Ok(domain) = DomainName::parse(name) else {
            return false;
        };
        let wildcard_pattern = |pattern: &str| {
            pattern
                .strip_prefix("*.")
                .filter(|suffix| {
                    name.len() > suffix.len()
                        && name.ends_with(suffix)
                        && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
                })
                .is_some()
        };
        let excluded = rules.iter().any(|rule| {
            rule.action == RuleAction::Exclude
                && rule.exclusions.is_empty()
                && (rule.pattern.eq_ignore_ascii_case(name) || wildcard_pattern(&rule.pattern))
        });
        if excluded {
            return false;
        }
        let exact_allowed = rules.iter().any(|rule| {
            rule.action == RuleAction::Allow
                && rule.pattern.eq_ignore_ascii_case(name)
                && rule.matches(&domain)
        });
        if exact_allowed {
            return true;
        }
        let longest = rules
            .iter()
            .filter(|rule| rule.action == RuleAction::Allow && rule.pattern.starts_with("*."))
            .filter(|rule| wildcard_pattern(&rule.pattern))
            .max_by_key(|rule| rule.pattern.len());
        longest.is_some_and(|rule| rule.matches(&domain))
    };
    // Static names share the same eight-name limit: auto may only fill the
    // room they leave, and a name mapped statically is never expanded twice.
    let room = DNS_PIN_MAX_HOSTS.saturating_sub(effective.static_hosts.len());
    for rule in rules {
        if effective.hosts.len() >= room {
            break;
        }
        if rule.action != RuleAction::Allow {
            continue;
        }
        if rule.pattern.starts_with("*.") || rule.pattern.contains('/') {
            continue;
        }
        if !policy_allows(&rule.pattern) {
            continue;
        }
        if effective
            .hosts
            .iter()
            .any(|host| host.eq_ignore_ascii_case(&rule.pattern))
            || effective
                .static_hosts
                .keys()
                .any(|host| host.eq_ignore_ascii_case(&rule.pattern))
        {
            continue;
        }
        effective.hosts.push(rule.pattern.clone());
    }
    // Explicit names are validated by the caller, but a direct caller may
    // pass more than the limit; the contract is a bounded result.
    effective.hosts.truncate(room);
    effective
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
/// An empty vector means "checked, no hijack"; `Err(())` means the check
/// could not run and the caller may retry.
fn pin_for(host: &str, keep: bool) -> Result<Vec<HostPin>, ()> {
    let answer = doh::query_a(host, DOH_TIMEOUT).map_err(|_| ())?;
    // An answer that carries no usable address needs no system lookup:
    // NXDOMAIN and NODATA are definitive, and only a non-zero status is a
    // transient error the caller retries.
    if answer.status != 0 || answer.addresses.is_empty() {
        return decide_pin(host, &answer, &[], keep);
    }
    // When the block already pins this name, the system answer is our own
    // mapping. DoH alone decides, which also avoids an untimed resolver call
    // on every pass after the first.
    let system = if keep {
        Vec::new()
    } else {
        resolve_system(host)
    };
    decide_pin(host, &answer, &system, keep)
}

/// Turns one DoH answer and the system answer into a pin decision.
///
/// NXDOMAIN is a definitive answer: the name is wrong, not the resolver.
/// Treating it as transient would let one typo freeze every other pin.
///
/// All usable addresses are pinned, not just the first: a single DoH edge can
/// be unreachable from this network while the next one works, and a block with
/// one dead address strands the name. The block is capped at
/// hosts_pin::MAX_ADDRESSES_PER_HOST addresses.
fn decide_pin(
    host: &str,
    answer: &doh::DohAnswer,
    system: &[Ipv4Addr],
    keep: bool,
) -> Result<Vec<HostPin>, ()> {
    if answer.status == 3 {
        return Ok(Vec::new());
    }
    if answer.status != 0 {
        return Err(());
    }
    if answer.addresses.is_empty() {
        // NOERROR without an A record (NODATA, AAAA-only, CNAME to AAAA) is a
        // definitive answer for an A lookup: there is nothing to pin. Calling
        // it transient would freeze every other pin behind one such name.
        return Ok(Vec::new());
    }
    if !keep && shares_address(system, &answer.addresses) {
        return Ok(Vec::new());
    }
    let mut addresses = answer.addresses.clone();
    addresses.sort_unstable();
    addresses.dedup();
    addresses.truncate(hosts_pin::MAX_ADDRESSES_PER_HOST);
    addresses
        .into_iter()
        .map(|address| HostPin::new(host, address).map_err(|_| ()))
        .collect()
}

/// Returns true when the two answer sets share at least one address.
fn shares_address(system: &[Ipv4Addr], doh: &[Ipv4Addr]) -> bool {
    system.iter().any(|address| doh.contains(address))
}

const MAX_ACTIVE_SYSTEM_LOOKUPS: usize = 8;
static ACTIVE_SYSTEM_LOOKUPS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct ActiveLookupGuard;

impl Drop for ActiveLookupGuard {
    fn drop(&mut self) {
        ACTIVE_SYSTEM_LOOKUPS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

fn try_acquire_lookup_slot() -> Option<ActiveLookupGuard> {
    let mut current = ACTIVE_SYSTEM_LOOKUPS.load(std::sync::atomic::Ordering::Acquire);
    loop {
        if current >= MAX_ACTIVE_SYSTEM_LOOKUPS {
            return None;
        }
        match ACTIVE_SYSTEM_LOOKUPS.compare_exchange_weak(
            current,
            current + 1,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        ) {
            Ok(_) => return Some(ActiveLookupGuard),
            Err(observed) => current = observed,
        }
    }
}

/// Returns the IPv4 addresses the system resolver reports for `host`.
///
/// `getaddrinfo` has no timeout, so the lookup runs on a short-lived helper
/// thread and only [`RESOLVE_TIMEOUT`] is awaited: a resolver that stalls
/// cannot hold a service stop past its window. A timed-out lookup answers
/// empty, which the caller treats like a mismatching answer.
fn resolve_system(host: &str) -> Vec<Ipv4Addr> {
    let Some(guard) = try_acquire_lookup_slot() else {
        return Vec::new();
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    let name = host.to_owned();
    let spawned = std::thread::Builder::new()
        .name("adpi-dns-lookup".to_owned())
        .spawn(move || {
            let _guard = guard;
            let _ = sender.send(resolve_system_blocking(&name));
        });
    if spawned.is_err() {
        return Vec::new();
    }
    receiver.recv_timeout(RESOLVE_TIMEOUT).unwrap_or_default()
}

fn resolve_system_blocking(host: &str) -> Vec<Ipv4Addr> {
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

    fn apply_ok(
        config: &DnsPinConfig,
        path: &Path,
        resolve: &Resolver<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<PinOutcome, hosts_pin::HostsPinError> {
        apply_at(config, path, resolve, &|_| true, cancelled)
    }

    fn temp_hosts(tag: &str, content: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("adpi-dns-pin-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts");
        std::fs::write(&path, content).unwrap();
        (dir, path)
    }

    const BLOCK: &str =
        "# BEGIN AdaptiveDPI DNS pin\n74.125.131.198 yt3.ggpht.com\n# END AdaptiveDPI DNS pin\n";

    #[test]
    fn a_failed_lookup_keeps_the_existing_block() {
        let (dir, path) = temp_hosts("failed", BLOCK);
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["yt3.ggpht.com".to_owned()],
        };
        let outcome = apply_ok(&config, &path, &|_, _| Err(()), &|| false).unwrap();
        assert_eq!(outcome.failed, 1);
        assert!(
            !outcome.changed,
            "a failed lookup must not rewrite the file"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), BLOCK);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_reachable_lookup_writes_the_pin() {
        let (dir, path) = temp_hosts("pinned", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["yt3.ggpht.com".to_owned()],
        };
        let address = Ipv4Addr::new(173, 194, 221, 198);
        let outcome = apply_ok(
            &config,
            &path,
            &|_, _| {
                HostPin::new("yt3.ggpht.com", address)
                    .map(|pin| vec![pin])
                    .map_err(|_| ())
            },
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.pinned, 1);
        assert!(outcome.changed);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("173.194.221.198 yt3.ggpht.com"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_clean_answer_clears_a_stale_block() {
        let (dir, path) = temp_hosts("clean", BLOCK);
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["yt3.ggpht.com".to_owned()],
        };
        let outcome = apply_ok(&config, &path, &|_, _| Ok(Vec::new()), &|| false).unwrap();
        assert_eq!(outcome.pinned, 0);
        assert!(outcome.changed);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn nxdomain_is_a_definitive_no_pin() {
        let answer = doh::DohAnswer {
            status: 3,
            addresses: Vec::new(),
            min_ttl: None,
        };
        assert!(decide_pin("typo.example", &answer, &[], false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn nodata_is_a_definitive_no_pin() {
        let answer = doh::DohAnswer {
            status: 0,
            addresses: Vec::new(),
            min_ttl: None,
        };
        assert!(decide_pin("aaaa-only.example", &answer, &[], false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_servfail_stays_transient() {
        let answer = doh::DohAnswer {
            status: 2,
            addresses: Vec::new(),
            min_ttl: None,
        };
        assert!(decide_pin("a.example", &answer, &[], false).is_err());
    }

    #[test]
    fn an_existing_pin_is_not_confirmed_by_itself() {
        let answer = doh::DohAnswer {
            status: 0,
            addresses: vec![Ipv4Addr::new(74, 125, 131, 198)],
            min_ttl: None,
        };
        // The system resolver answers with the address from our own block.
        let system = answer.addresses.clone();
        assert!(
            !decide_pin("yt3.ggpht.com", &answer, &system, true)
                .unwrap()
                .is_empty(),
            "a name the block pins must stay pinned"
        );
        assert!(
            decide_pin("yt3.ggpht.com", &answer, &system, false)
                .unwrap()
                .is_empty(),
            "without a block the same answer is a clean match"
        );
    }

    #[test]
    fn the_block_itself_tells_the_resolver_to_keep_the_pin() {
        let (dir, path) = temp_hosts("keep-apply", BLOCK);
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["yt3.ggpht.com".to_owned()],
        };
        let seen = std::cell::Cell::new(false);
        let outcome = apply_ok(
            &config,
            &path,
            &|host, keep| {
                seen.set(keep);
                HostPin::new(host, Ipv4Addr::new(64, 233, 164, 198))
                    .map(|pin| vec![pin])
                    .map_err(|_| ())
            },
            &|| false,
        )
        .unwrap();

        assert!(
            seen.get(),
            "an existing block must be reported to the resolver"
        );
        assert!(outcome.changed);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("64.233.164.198 yt3.ggpht.com"),
            "the rotated address replaces the old pin"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_bad_name_does_not_freeze_the_others() {
        let (dir, path) = temp_hosts("mixed", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["a.example".to_owned(), "b.example".to_owned()],
        };
        // The first name resolves, the second fails: nothing may be written,
        // so the pass is repeated by the caller instead of guessing.
        let outcome = apply_ok(
            &config,
            &path,
            &|host, _| {
                if host == "a.example" {
                    HostPin::new(host, Ipv4Addr::new(1, 1, 1, 1))
                        .map(|pin| vec![pin])
                        .map_err(|_| ())
                } else {
                    Err(())
                }
            },
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.pinned, 0);
        assert!(!outcome.changed);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "127.0.0.1 localhost\n"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_cancelled_pass_leaves_the_file_alone() {
        let (dir, path) = temp_hosts("cancelled", BLOCK);
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["yt3.ggpht.com".to_owned()],
        };
        let outcome = apply_ok(&config, &path, &|_, _| Ok(Vec::new()), &|| true).unwrap();
        assert!(!outcome.changed);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), BLOCK);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn matching_answers_never_pin() {
        // The comparison itself is covered by the hosts block tests; this keeps
        // the "no mismatch, no pin" contract explicit and offline.
        let system = [Ipv4Addr::new(142, 250, 1, 1)];
        let doh = [Ipv4Addr::new(142, 250, 1, 1), Ipv4Addr::new(142, 250, 1, 2)];
        assert!(shares_address(&system, &doh));
    }

    #[test]
    fn all_doh_addresses_are_pinned_up_to_the_block_cap() {
        let mut addresses: Vec<Ipv4Addr> =
            (1..=6).map(|last| Ipv4Addr::new(192, 0, 2, last)).collect();
        // Unsorted input must produce a stable sorted block.
        addresses.reverse();
        let answer = doh::DohAnswer {
            status: 0,
            addresses,
            min_ttl: None,
        };
        let pins = decide_pin(
            "cdn.example",
            &answer,
            &[Ipv4Addr::new(188, 186, 154, 88)],
            false,
        )
        .unwrap();
        let addresses: Vec<Ipv4Addr> = pins.iter().map(|pin| pin.address).collect();
        assert_eq!(
            addresses.len(),
            hosts_pin::MAX_ADDRESSES_PER_HOST,
            "the block is capped"
        );
        assert_eq!(
            addresses,
            vec![
                Ipv4Addr::new(192, 0, 2, 1),
                Ipv4Addr::new(192, 0, 2, 2),
                Ipv4Addr::new(192, 0, 2, 3),
                Ipv4Addr::new(192, 0, 2, 4),
            ],
            "the lowest four addresses are kept"
        );
        let mut sorted = addresses.clone();
        sorted.sort_unstable();
        assert_eq!(addresses, sorted, "addresses are written in a stable order");
    }

    #[test]
    fn pinned_counts_names_not_addresses() {
        let (dir, path) = temp_hosts("multi", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["cdn.example".to_owned()],
        };
        let outcome = apply_ok(
            &config,
            &path,
            &|_, _| {
                Ok(vec![
                    HostPin::new("cdn.example", Ipv4Addr::new(192, 0, 2, 10)).unwrap(),
                    HostPin::new("cdn.example", Ipv4Addr::new(192, 0, 2, 11)).unwrap(),
                ])
            },
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.pinned, 1, "one name, two addresses");
        assert!(outcome.changed);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("192.0.2.10 cdn.example"), "{text}");
        assert!(text.contains("192.0.2.11 cdn.example"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_second_pass_over_an_unchanged_answer_reports_no_change() {
        let (dir, path) = temp_hosts("second-pass", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 600,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["cdn.example".to_owned()],
        };
        let pins = || {
            Ok(vec![
                HostPin::new("cdn.example", Ipv4Addr::new(192, 0, 2, 10)).unwrap(),
                HostPin::new("cdn.example", Ipv4Addr::new(192, 0, 2, 11)).unwrap(),
            ])
        };
        let first = apply_ok(&config, &path, &|_, _| pins(), &|| false).unwrap();
        assert!(first.changed, "the first pass writes the block");
        let second = apply_ok(&config, &path, &|_, _| pins(), &|| false).unwrap();
        assert!(
            !second.changed,
            "an unchanged multi-address answer must not rewrite the file"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_pins_from_the_resolver_are_written_once() {
        let (dir, path) = temp_hosts("resolver-duplicates", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["cdn.example".to_owned()],
        };
        let pin = HostPin::new("cdn.example", Ipv4Addr::new(192, 0, 2, 10)).unwrap();
        let outcome =
            apply_ok(&config, &path, &|_, _| Ok(vec![pin.clone(); 3]), &|| false).unwrap();
        assert_eq!(outcome.pinned, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("192.0.2.10 cdn.example").count(), 1, "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    #[ignore = "live network probe: needs DoH and the system resolver"]
    fn live_probe_pins_a_hijacked_name() {
        let system = resolve_system("yt3.ggpht.com");
        let pin = pin_for("yt3.ggpht.com", false).expect("DoH must answer");
        eprintln!("system={system:?} pin={pin:?}");
        assert!(!pin.is_empty(), "the hijacked name must be pinned");
    }

    #[test]
    fn a_one_shot_schedule_stops_after_the_first_success() {
        let mut schedule = PassSchedule::new(0);
        assert_eq!(schedule.next_delay(0), None, "no re-check is configured");
    }

    #[test]
    fn a_pass_cancelled_between_names_is_marked_and_writes_nothing() {
        let (dir, path) = temp_hosts("cancelled-midway", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["a.example".to_owned(), "b.example".to_owned()],
        };
        let calls = std::cell::Cell::new(0_u32);
        let outcome = apply_ok(
            &config,
            &path,
            &|_, _| {
                Ok(vec![
                    HostPin::new("a.example", Ipv4Addr::new(192, 0, 2, 1)).unwrap()
                ])
            },
            &|| {
                let seen = calls.get();
                calls.set(seen + 1);
                seen >= 1
            },
        )
        .unwrap();
        assert!(outcome.cancelled);
        assert_eq!(outcome.checked, 1, "the second name was never checked");
        assert!(!outcome.changed);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "127.0.0.1 localhost\n"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_name_that_fails_the_certificate_probe_is_unpinned() {
        let (dir, path) = temp_hosts("verify-drop", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            hosts: vec!["a.example".to_owned()],
            verify: true,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| {
                Ok(vec![
                    HostPin::new("a.example", Ipv4Addr::new(192, 0, 2, 1)).unwrap()
                ])
            },
            &|_| false,
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.pinned, 0, "the unproven pin is removed again");
        assert_eq!(outcome.failed, 1);
        assert!(outcome.changed);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "127.0.0.1 localhost\n",
            "the block is gone, the original file is back"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_name_that_passes_the_certificate_probe_keeps_its_pin() {
        let (dir, path) = temp_hosts("verify-keep", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            hosts: vec!["a.example".to_owned()],
            verify: true,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| {
                Ok(vec![
                    HostPin::new("a.example", Ipv4Addr::new(192, 0, 2, 1)).unwrap()
                ])
            },
            &|_| true,
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.pinned, 1);
        assert_eq!(outcome.failed, 0);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("192.0.2.1 a.example"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn verification_is_skipped_when_disabled_and_runs_once_per_name() {
        let (dir, path) = temp_hosts("verify-seam", "127.0.0.1 localhost\n");
        let probes = std::cell::Cell::new(0_u32);
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            hosts: vec!["a.example".to_owned()],
            verify: true,
        };
        apply_at(
            &config,
            &path,
            &|_, _| {
                Ok(vec![
                    HostPin::new("a.example", Ipv4Addr::new(192, 0, 2, 1)).unwrap(),
                    HostPin::new("a.example", Ipv4Addr::new(192, 0, 2, 2)).unwrap(),
                ])
            },
            &|_| {
                probes.set(probes.get() + 1);
                true
            },
            &|| false,
        )
        .unwrap();
        assert_eq!(probes.get(), 1, "one probe per name, not per address");

        let mut unverified = config;
        unverified.verify = false;
        apply_at(
            &unverified,
            &path,
            &|_, _| {
                Ok(vec![
                    HostPin::new("a.example", Ipv4Addr::new(192, 0, 2, 3)).unwrap()
                ])
            },
            &|_| panic!("verification must not run when disabled"),
            &|| false,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn a_partial_probe_keeps_only_the_verified_name() {
        let (dir, path) = temp_hosts("verify-partial", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            hosts: vec!["good.example".to_owned(), "bad.example".to_owned()],
            verify: true,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|host, _| {
                let address = if host == "good.example" {
                    Ipv4Addr::new(192, 0, 2, 10)
                } else {
                    Ipv4Addr::new(192, 0, 2, 11)
                };
                Ok(vec![HostPin::new(host, address).unwrap()])
            },
            &|host| host == "good.example",
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.pinned, 1, "only the verified name stays pinned");
        assert_eq!(outcome.failed, 1, "the unverified name counts as failed");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("192.0.2.10 good.example"), "{text}");
        assert!(
            !text.contains("192.0.2.11 bad.example"),
            "the failing pin is removed: {text}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn a_stop_during_verification_cancels_the_pass() {
        let (dir, path) = temp_hosts("verify-cancel", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            hosts: vec!["a.example".to_owned(), "b.example".to_owned()],
            verify: true,
        };
        let stopped = std::cell::Cell::new(false);
        let outcome = apply_at(
            &config,
            &path,
            &|host, _| {
                Ok(vec![
                    HostPin::new(host, Ipv4Addr::new(192, 0, 2, 1)).unwrap()
                ])
            },
            &|_| {
                stopped.set(true);
                true
            },
            &|| stopped.get(),
        )
        .unwrap();
        assert!(
            outcome.cancelled,
            "a stop noticed while probing must not publish a partial result"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_probe_budget_fits_the_service_wait() {
        assert!(
            VERIFY_TIMEOUT * 4 < Duration::from_secs(15),
            "four probe phases must stay under the service stop wait"
        );
    }

    #[test]
    fn a_cancelled_pass_writes_nothing_and_says_so() {
        let (dir, path) = temp_hosts("cancelled-pass", BLOCK);
        let config = DnsPinConfig {
            enabled: true,
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
            hosts: vec!["yt3.ggpht.com".to_owned()],
        };
        let outcome = apply_ok(
            &config,
            &path,
            &|_, _| {
                Ok(vec![HostPin::new(
                    "yt3.ggpht.com",
                    Ipv4Addr::new(173, 194, 221, 198),
                )
                .unwrap()])
            },
            &|| true,
        )
        .unwrap();
        assert!(outcome.cancelled, "a stopped pass is not a result");
        assert!(!outcome.changed);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), BLOCK);
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn auto_expands_exact_allowlist_domains_only() {
        let rule = |pattern: &str, action: RuleAction| DomainRule {
            pattern: pattern.to_owned(),
            action,
            strategy_candidates: Vec::new(),
            exclusions: Vec::new(),
            group: None,
            no_direct: false,
            quic_action: None,
        };
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["explicit.example".to_owned()],
            refresh_seconds: 0,
            auto: true,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
        };
        let rules = vec![
            rule("explicit.example", RuleAction::Allow),
            rule("insta.example", RuleAction::Allow),
            rule("*.skip.example", RuleAction::Allow),
            rule("excluded.example", RuleAction::Exclude),
            rule("10.0.0.0/8", RuleAction::Allow),
            rule("second.example", RuleAction::Allow),
        ];
        let effective = effective_config(&config, &rules);
        assert_eq!(
            effective.hosts,
            vec![
                "explicit.example".to_owned(),
                "insta.example".to_owned(),
                "second.example".to_owned()
            ],
            "explicit stays first, duplicates, wildcards, excludes and CIDR are skipped"
        );
    }

    #[test]
    fn auto_off_keeps_the_configured_names() {
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["explicit.example".to_owned()],
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
        };
        let rules = vec![DomainRule {
            pattern: "insta.example".to_owned(),
            action: RuleAction::Allow,
            strategy_candidates: Vec::new(),
            exclusions: Vec::new(),
            group: None,
            no_direct: false,
            quic_action: None,
        }];
        assert_eq!(effective_config(&config, &rules).hosts, config.hosts);
    }

    #[test]
    fn auto_respects_the_name_limit() {
        let rules: Vec<DomainRule> = (0..DNS_PIN_MAX_HOSTS + 4)
            .map(|index| DomainRule {
                pattern: format!("h{index}.example"),
                action: RuleAction::Allow,
                strategy_candidates: Vec::new(),
                exclusions: Vec::new(),
                group: None,
                no_direct: false,
                quic_action: None,
            })
            .collect();
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: true,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
        };
        assert_eq!(
            effective_config(&config, &rules).hosts.len(),
            DNS_PIN_MAX_HOSTS,
            "the combined list stays within the limit"
        );
    }
    #[test]
    fn auto_skips_excluded_names_and_bounds_a_long_explicit_list() {
        let rule = |pattern: &str, action: RuleAction, exclusions: Vec<&str>| DomainRule {
            pattern: pattern.to_owned(),
            action,
            strategy_candidates: Vec::new(),
            exclusions: exclusions.into_iter().map(str::to_owned).collect(),
            group: None,
            no_direct: false,
            quic_action: None,
        };
        let rules = vec![
            rule("self.example", RuleAction::Allow, vec!["self.example"]),
            rule(
                "reallowed.example",
                RuleAction::Allow,
                vec!["reallowed.example"],
            ),
            rule("reallowed.example", RuleAction::Allow, Vec::new()),
            rule(
                "x.fallback.example",
                RuleAction::Allow,
                vec!["x.fallback.example"],
            ),
            rule("*.fallback.example", RuleAction::Allow, Vec::new()),
            rule("x.two.example", RuleAction::Allow, vec!["x.two.example"]),
            rule("*.example", RuleAction::Allow, Vec::new()),
            rule("*.two.example", RuleAction::Allow, vec!["x.two.example"]),
            rule(
                "wild-excluded.example",
                RuleAction::Allow,
                vec!["*.example"],
            ),
            rule("*.wild.example", RuleAction::Exclude, Vec::new()),
            rule("sub.wild.example", RuleAction::Allow, Vec::new()),
            rule("open.example", RuleAction::Allow, Vec::new()),
        ];
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["Open.Example".to_owned()],
            refresh_seconds: 0,
            auto: true,
            static_hosts: std::collections::BTreeMap::new(),
            verify: true,
        };
        let effective = effective_config(&config, &rules);
        let mut hosts = effective.hosts.clone();
        hosts.sort();
        assert_eq!(
            hosts,
            vec![
                "Open.Example".to_owned(),
                "reallowed.example".to_owned(),
                "self.example".to_owned(),
                "wild-excluded.example".to_owned(),
                "x.fallback.example".to_owned()
            ],
            "a wildcard exclude wins, a second allow re-allows, exact exclusions fall back to the wildcard allow, the longest wildcard never falls back to a shorter one, and the case-only duplicate is skipped"
        );

        // The contract bounds the result even if a direct caller passes more
        // names than the configuration validation would accept.
        let long: Vec<String> = (0..DNS_PIN_MAX_HOSTS + 2)
            .map(|index| format!("explicit{index}.example"))
            .collect();
        let mut unverified = config.clone();
        unverified.hosts = long;
        assert_eq!(
            effective_config(&unverified, &[]).hosts.len(),
            DNS_PIN_MAX_HOSTS,
            "the result is truncated to the limit"
        );
    }
    #[test]
    fn a_static_mapping_bypasses_doh_and_is_written() {
        let (dir, path) = temp_hosts("static", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: false,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| panic!("a static mapping must not query DoH"),
            &|_| panic!("verification is off"),
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.checked, 1);
        assert_eq!(outcome.pinned, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("192.0.2.50 proxy.example"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_static_mapping_that_fails_the_probe_is_removed() {
        let (dir, path) = temp_hosts("static-verify", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: true,
        };
        let outcome = apply_at(&config, &path, &|_, _| Ok(Vec::new()), &|_| false, &|| {
            false
        })
        .unwrap();
        assert_eq!(outcome.pinned, 0);
        assert_eq!(outcome.failed, 1);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "127.0.0.1 localhost\n"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn static_and_doh_names_share_the_counts() {
        let (dir, path) = temp_hosts("static-count", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["doh.example".to_owned()],
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: false,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| {
                Ok(vec![HostPin::new(
                    "doh.example",
                    Ipv4Addr::new(192, 0, 2, 10),
                )
                .unwrap()])
            },
            &|_| true,
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.checked, 2);
        assert_eq!(outcome.pinned, 2);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("192.0.2.10 doh.example"), "{text}");
        assert!(text.contains("192.0.2.50 proxy.example"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn a_disabled_section_never_writes_static_mappings() {
        let (dir, path) = temp_hosts(
            "static-disabled",
            "# BEGIN AdaptiveDPI DNS pin\n192.0.2.1 yt3.ggpht.com\n# END AdaptiveDPI DNS pin\n",
        );
        let config = DnsPinConfig {
            enabled: false,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: true,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| panic!("disabled section must not query DoH"),
            &|_| panic!("disabled section must not verify"),
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.checked, 0);
        assert_eq!(outcome.pinned, 0);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("192.0.2.50"),
            "a disabled section must not pin: {text}"
        );
        assert!(!text.contains("192.0.2.1 yt3.ggpht.com"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_static_mapping_that_passes_the_probe_is_kept() {
        let (dir, path) = temp_hosts("static-verified", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: true,
        };
        let outcome =
            apply_at(&config, &path, &|_, _| Ok(Vec::new()), &|_| true, &|| false).unwrap();
        assert_eq!(outcome.pinned, 1);
        assert_eq!(outcome.failed, 0);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("192.0.2.50 proxy.example"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn static_names_leave_no_room_for_auto() {
        let rules: Vec<DomainRule> = (0..3)
            .map(|index| DomainRule {
                pattern: format!("h{index}.example"),
                action: RuleAction::Allow,
                strategy_candidates: Vec::new(),
                exclusions: Vec::new(),
                group: None,
                no_direct: false,
                quic_action: None,
            })
            .collect();
        let statics: std::collections::BTreeMap<String, Ipv4Addr> = (0..DNS_PIN_MAX_HOSTS)
            .map(|index| {
                (
                    format!("s{index}.example"),
                    Ipv4Addr::new(192, 0, 2, u8::try_from(index + 1).unwrap()),
                )
            })
            .collect();
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: true,
            static_hosts: statics,
            verify: true,
        };
        let effective = effective_config(&config, &rules);
        assert!(
            effective.hosts.is_empty(),
            "eight static names leave no room: {:?}",
            effective.hosts
        );
        assert!(
            !effective
                .hosts
                .iter()
                .any(|name| config.static_hosts.contains_key(name)),
            "a static name is never expanded twice"
        );
    }
    #[test]
    fn an_overlap_from_a_direct_caller_writes_one_line_and_counts_once() {
        let (dir, path) = temp_hosts("static-overlap", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["proxy.example".to_owned()],
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: false,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| panic!("the static mapping must win for an overlapping name"),
            &|_| true,
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.checked, 1);
        assert_eq!(outcome.pinned, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text.matches("proxy.example").count(),
            1,
            "one name, one line: {text}"
        );
        assert!(text.contains("192.0.2.50 proxy.example"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_stop_during_the_static_loop_cancels_the_pass() {
        let (dir, path) = temp_hosts(
            "static-cancel",
            "# BEGIN AdaptiveDPI DNS pin\n192.0.2.1 old.example\n# END AdaptiveDPI DNS pin\n",
        );
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([
                ("a.example".to_owned(), Ipv4Addr::new(192, 0, 2, 10)),
                ("b.example".to_owned(), Ipv4Addr::new(192, 0, 2, 11)),
            ]),
            verify: false,
        };
        let calls = std::cell::Cell::new(0_u32);
        let outcome = apply_at(&config, &path, &|_, _| Ok(Vec::new()), &|_| true, &|| {
            let seen = calls.get();
            calls.set(seen + 1);
            seen >= 1
        })
        .unwrap();
        assert!(outcome.cancelled, "a cancelled static pass is not a result");
        assert_eq!(outcome.checked, 1, "the second mapping was never examined");
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("old.example"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_failed_doh_name_skips_static_mappings_and_keeps_the_block() {
        let (dir, path) = temp_hosts(
            "static-failopen",
            "# BEGIN AdaptiveDPI DNS pin\n192.0.2.1 old.example\n# END AdaptiveDPI DNS pin\n",
        );
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["doh.example".to_owned()],
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: false,
        };
        let outcome = apply_at(&config, &path, &|_, _| Err(()), &|_| true, &|| false).unwrap();
        assert_eq!(outcome.failed, 1);
        assert_eq!(outcome.checked, 1, "only the DoH name was examined");
        assert_eq!(outcome.pinned, 0, "no static mapping was built");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("192.0.2.50"),
            "static mappings wait for a clean pass: {text}"
        );
        assert!(text.contains("192.0.2.1 old.example"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn auto_never_adds_a_statically_mapped_name() {
        let rule = |pattern: &str| DomainRule {
            pattern: pattern.to_owned(),
            action: RuleAction::Allow,
            strategy_candidates: Vec::new(),
            exclusions: Vec::new(),
            group: None,
            no_direct: false,
            quic_action: None,
        };
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: true,
            static_hosts: std::collections::BTreeMap::from([(
                "h0.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 1),
            )]),
            verify: true,
        };
        let effective = effective_config(&config, &[rule("H0.Example"), rule("h1.example")]);
        assert_eq!(
            effective.hosts,
            vec!["h1.example".to_owned()],
            "the static name keeps room and is not duplicated"
        );
    }

    #[test]
    fn a_partial_probe_can_mix_doh_and_static_names() {
        let (dir, path) = temp_hosts("static-mixed", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["doh.example".to_owned()],
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "static.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: true,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| {
                Ok(vec![HostPin::new(
                    "doh.example",
                    Ipv4Addr::new(192, 0, 2, 10),
                )
                .unwrap()])
            },
            &|host| host == "doh.example",
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.pinned, 1);
        assert_eq!(outcome.failed, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("192.0.2.10 doh.example"), "{text}");
        assert!(!text.contains("static.example"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_static_only_block_is_idempotent() {
        let (dir, path) = temp_hosts("static-idempotent", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: Vec::new(),
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: false,
        };
        let verifier = &|_: &str| true;
        let first = apply_at(&config, &path, &|_, _| Ok(Vec::new()), verifier, &|| false).unwrap();
        assert!(first.changed);
        let second = apply_at(&config, &path, &|_, _| Ok(Vec::new()), verifier, &|| false).unwrap();
        assert!(
            !second.changed,
            "an unchanged static block is not rewritten"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn a_case_variant_overlap_still_writes_one_line() {
        let (dir, path) = temp_hosts("static-case-overlap", "127.0.0.1 localhost\n");
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["Proxy.Example".to_owned()],
            refresh_seconds: 0,
            auto: false,
            static_hosts: std::collections::BTreeMap::from([(
                "proxy.example".to_owned(),
                Ipv4Addr::new(192, 0, 2, 50),
            )]),
            verify: false,
        };
        let outcome = apply_at(
            &config,
            &path,
            &|_, _| panic!("the static mapping must win for a case-variant overlap"),
            &|_| true,
            &|| false,
        )
        .unwrap();
        assert_eq!(outcome.checked, 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text.to_ascii_lowercase().matches("proxy.example").count(),
            1,
            "one normalised name, one line: {text}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn a_failed_pass_retries_twice_before_giving_up() {
        let mut schedule = PassSchedule::new(0);
        assert_eq!(schedule.next_delay(1), Some(Duration::from_secs(10)));
        assert_eq!(schedule.next_delay(2), Some(Duration::from_secs(45)));
        assert_eq!(
            schedule.next_delay(1),
            None,
            "a one-shot schedule gives up after two retries"
        );
    }

    #[test]
    fn a_refreshing_schedule_keeps_retrying_at_the_configured_interval() {
        let mut schedule = PassSchedule::new(600);
        assert_eq!(schedule.next_delay(0), Some(Duration::from_secs(600)));
        assert_eq!(schedule.next_delay(1), Some(Duration::from_secs(10)));
        assert_eq!(schedule.next_delay(1), Some(Duration::from_secs(45)));
        assert_eq!(
            schedule.next_delay(1),
            Some(Duration::from_secs(600)),
            "after the retries the schedule waits for the next refresh"
        );
        assert_eq!(
            schedule.next_delay(0),
            Some(Duration::from_secs(600)),
            "a successful refresh keeps the interval"
        );
    }
    #[test]
    fn disjoint_answers_pin() {
        let system = [Ipv4Addr::new(188, 186, 154, 79)];
        let doh = [Ipv4Addr::new(74, 125, 131, 198)];
        assert!(!shares_address(&system, &doh));
    }

    #[test]
    fn existing_pin_match_ignores_ascii_case() {
        let uppercase_block = BLOCK.replace("yt3.ggpht.com", "YT3.GGPHT.COM");
        let (dir, hosts) = temp_hosts("case-pin", &uppercase_block);
        let config = DnsPinConfig {
            enabled: true,
            hosts: vec!["yt3.ggpht.com".to_owned()],
            refresh_seconds: 0,
            verify: false,
            auto: false,
            static_hosts: std::collections::BTreeMap::new(),
        };
        let saw_keep = std::cell::Cell::new(false);
        let outcome = apply_at(
            &config,
            &hosts,
            &|_host, keep| {
                saw_keep.set(keep);
                Ok(vec![HostPin::new(
                    "yt3.ggpht.com",
                    Ipv4Addr::new(1, 2, 3, 4),
                )
                .unwrap()])
            },
            &|_pin| true,
            &|| false,
        )
        .expect("apply_at succeeds");
        assert!(
            saw_keep.get(),
            "existing pin host must match case-insensitively"
        );
        assert_eq!(outcome.pinned, 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
