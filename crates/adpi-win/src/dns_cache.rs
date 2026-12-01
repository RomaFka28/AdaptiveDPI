//! In-memory DNS observation cache that also acts as the resolver view.
//!
//! The cache stores only pairs the packet path or the control plane already
//! observed. It never sends a DNS query, never reads the Windows resolver
//! cache and needs no administrator rights.
//!
//! Every observation carries its own TTL, so the cache is suitable for
//! classification of IP-only flows: a domain is evidence only while the record
//! is fresh. Two safety bounds keep that evidence honest:
//!
//! - a hostile or misconfigured multi-year TTL is capped by
//!   [`MAX_OBSERVATION_TTL_MS`];
//! - a wall clock that moved backwards makes freshness unknown, so the lookup
//!   answers `None` instead of guessing "fresh".
//!
//! The cache is bounded in entry count as well. Observations are driven by
//! network input, so an unbounded map would be a memory-exhaustion surface.
//!
//! [`DnsCache`] is the plain, single-owner form used by tests and by callers
//! that already hold the only reference. [`SharedDnsCache`] wraps it in
//! `Arc<RwLock<...>>` and implements [`adpi_core::DomainResolver`], so the
//! packet thread can read it while the control plane publishes observations.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use adpi_core::DomainResolver;
use adpi_model::DomainName;

/// Default observation lifetime: one minute.
pub const DEFAULT_TTL_MS: u64 = 60_000;

/// Upper bound for one observation, regardless of the DNS answer.
///
/// One hour keeps classification evidence bounded even when the resolver was
/// given an absurd TTL. A longer value would let a single stale answer classify
/// traffic for days.
pub const MAX_OBSERVATION_TTL_MS: u64 = 3_600_000;

/// Default maximum number of stored observations.
///
/// The cache is fed by network observations; a fixed bound prevents a flood of
/// unique addresses from growing the map without limit.
pub const DEFAULT_CAPACITY: usize = 4_096;

#[derive(Clone, Debug)]
struct Entry {
    domain: DomainName,
    observed_ms: u64,
    ttl_ms: u64,
}

impl Entry {
    /// Returns true only while the observation is strictly inside its TTL.
    fn is_fresh(&self, now_ms: u64) -> bool {
        now_ms
            .checked_sub(self.observed_ms)
            .is_some_and(|elapsed| elapsed < self.ttl_ms)
    }
}

/// Deterministic in-memory cache with a per-observation TTL.
///
/// Time is supplied by the caller, so tests do not depend on the system clock
/// and production can use the same wall-clock value the pipeline passes to
/// [`adpi_core::DomainResolver::by_ip_at`].
#[derive(Clone, Debug)]
pub struct DnsCache {
    default_ttl_ms: u64,
    capacity: usize,
    entries: HashMap<IpAddr, Entry>,
}

impl DnsCache {
    /// Creates an empty cache with the given default TTL and the default bound.
    #[must_use]
    pub fn new(ttl_ms: u64) -> Self {
        Self::with_capacity(ttl_ms, DEFAULT_CAPACITY)
    }

    /// Creates an empty cache with an explicit default TTL and entry bound.
    ///
    /// A zero capacity is raised to one: a cache that can never store anything
    /// would silently disable DNS classification.
    #[must_use]
    pub fn with_capacity(ttl_ms: u64, capacity: usize) -> Self {
        Self {
            default_ttl_ms: ttl_ms.min(MAX_OBSERVATION_TTL_MS),
            capacity: capacity.max(1),
            entries: HashMap::new(),
        }
    }

    /// Returns the default TTL for observations without their own value.
    #[must_use]
    pub const fn ttl_ms(&self) -> u64 {
        self.default_ttl_ms
    }

    /// Returns the maximum number of stored observations.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Stores an observation with the cache's default TTL.
    pub fn insert(&mut self, ip: IpAddr, domain: DomainName, now_ms: u64) {
        self.insert_with_ttl(ip, domain, self.default_ttl_ms, now_ms);
    }

    /// Stores an observation with its own TTL, bounded by the safety cap.
    ///
    /// When the cache is full, expired entries are removed first and the oldest
    /// remaining observation is evicted. Eviction is deterministic regardless
    /// of hash iteration order.
    pub fn insert_with_ttl(&mut self, ip: IpAddr, domain: DomainName, ttl_ms: u64, now_ms: u64) {
        let ttl_ms = ttl_ms.min(MAX_OBSERVATION_TTL_MS);
        if !self.entries.contains_key(&ip) && self.fill_is_full(now_ms) {
            self.evict_oldest();
        }
        self.entries.insert(
            ip,
            Entry {
                domain,
                observed_ms: now_ms,
                ttl_ms,
            },
        );
    }

    /// Removes expired entries before an insert can need room.
    fn fill_is_full(&mut self, now_ms: u64) -> bool {
        if self.entries.len() < self.capacity {
            return false;
        }
        self.purge(now_ms);
        self.entries.len() >= self.capacity
    }

    /// Removes the oldest remaining observation deterministically.
    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .entries
            .iter()
            .min_by_key(|(ip, entry)| (entry.observed_ms, **ip))
            .map(|(ip, _)| *ip)
        {
            self.entries.remove(&oldest);
        }
    }

    /// Returns the domain only while the observation is fresh.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr, now_ms: u64) -> Option<&DomainName> {
        self.entries
            .get(&ip)
            .filter(|entry| entry.is_fresh(now_ms))
            .map(|entry| &entry.domain)
    }

    /// Removes stale observations and returns how many were dropped.
    pub fn purge(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.is_fresh(now_ms));
        before - self.entries.len()
    }

    /// Returns the number of stored entries, including stale ones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when nothing is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes every observation.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

impl DomainResolver for DnsCache {
    /// Returns `None`: without an observation time the freshness is unknown.
    ///
    /// The pipeline uses [`DomainResolver::by_ip_at`]. Answering here would
    /// ignore the TTL and could classify traffic from a stale record.
    fn by_ip(&self, _ip: IpAddr) -> Option<DomainName> {
        None
    }

    fn by_ip_at(&self, ip: IpAddr, now_ms: u64) -> Option<DomainName> {
        self.lookup(ip, now_ms).cloned()
    }
}

/// Shared, thread-safe view of [`DnsCache`].
///
/// Clones refer to the same cache. The packet thread reads through
/// [`DomainResolver::by_ip_at`] while the control plane publishes observations
/// through [`SharedDnsCache::observe`].
#[derive(Clone, Debug)]
pub struct SharedDnsCache {
    inner: Arc<RwLock<DnsCache>>,
}

impl Default for SharedDnsCache {
    fn default() -> Self {
        Self::new(DEFAULT_TTL_MS)
    }
}

impl SharedDnsCache {
    /// Creates an empty shared cache with the given default TTL.
    #[must_use]
    pub fn new(ttl_ms: u64) -> Self {
        Self::with_capacity(ttl_ms, DEFAULT_CAPACITY)
    }

    /// Creates an empty shared cache with an explicit default TTL and bound.
    #[must_use]
    pub fn with_capacity(ttl_ms: u64, capacity: usize) -> Self {
        Self {
            inner: Arc::new(RwLock::new(DnsCache::with_capacity(ttl_ms, capacity))),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, DnsCache> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, DnsCache> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Publishes a TTL-bounded observation.
    ///
    /// Returns false and stores nothing when `ttl_ms` is zero: the answer would
    /// already be stale, and keeping it would only grow the map. A hostile TTL
    /// is capped by [`MAX_OBSERVATION_TTL_MS`].
    pub fn observe(&self, ip: IpAddr, domain: DomainName, ttl_ms: u64, now_ms: u64) -> bool {
        if ttl_ms == 0 {
            return false;
        }
        self.write().insert_with_ttl(ip, domain, ttl_ms, now_ms);
        true
    }

    /// Publishes an observation with the cache's default TTL.
    pub fn observe_default(&self, ip: IpAddr, domain: DomainName, now_ms: u64) -> bool {
        let ttl_ms = self.read().ttl_ms();
        self.observe(ip, domain, ttl_ms, now_ms)
    }

    /// Returns the domain only while the observation is fresh.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr, now_ms: u64) -> Option<DomainName> {
        self.read().lookup(ip, now_ms).cloned()
    }

    /// Removes stale observations and returns how many were dropped.
    pub fn purge(&self, now_ms: u64) -> usize {
        self.write().purge(now_ms)
    }

    /// Returns the number of stored entries, including stale ones.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// Returns true when nothing is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    /// Returns the default TTL for observations without their own value.
    #[must_use]
    pub fn ttl_ms(&self) -> u64 {
        self.read().ttl_ms()
    }

    /// Returns the maximum number of stored observations.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.read().capacity()
    }

    /// Removes every observation.
    pub fn clear(&self) {
        self.write().clear();
    }
}

impl DomainResolver for SharedDnsCache {
    /// Returns `None`: without an observation time the freshness is unknown.
    fn by_ip(&self, _ip: IpAddr) -> Option<DomainName> {
        None
    }

    fn by_ip_at(&self, ip: IpAddr, now_ms: u64) -> Option<DomainName> {
        self.lookup(ip, now_ms)
    }
}
