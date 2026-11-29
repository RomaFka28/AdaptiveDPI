//! In-memory DNS cache для MVP.
//!
//! Кэш хранит только то, что уже наблюдал packet pipeline: пары IP → домен из
//! ответов DNS. Он не делает сетевых запросов, не читает системный DNS-кэш и
//! не требует прав администратора. Запись считается устаревшей, когда с
//! момента вставки прошло `ttl_ms` миллисекунд.

use std::collections::HashMap;
use std::net::IpAddr;

use adpi_model::DomainName;

/// TTL по умолчанию: одна минута.
pub const DEFAULT_TTL_MS: u64 = 60_000;

#[derive(Clone, Debug)]
struct Entry {
    domain: DomainName,
    inserted_ms: u64,
}

/// Детерминированный in-memory кэш с TTL.
///
/// Время передаётся вызывающим кодом, поэтому тесты не зависят от системных
/// часов, а сервис использует монотонные миллисекунды.
#[derive(Clone, Debug)]
pub struct DnsCache {
    ttl_ms: u64,
    entries: HashMap<IpAddr, Entry>,
}

impl DnsCache {
    /// Создаёт пустой кэш с заданным TTL.
    #[must_use]
    pub fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms,
            entries: HashMap::new(),
        }
    }

    /// Возвращает TTL кэша в миллисекундах.
    #[must_use]
    pub const fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    /// Сохраняет наблюдённую пару IP → домен.
    pub fn insert(&mut self, ip: IpAddr, domain: DomainName, now_ms: u64) {
        self.entries.insert(
            ip,
            Entry {
                domain,
                inserted_ms: now_ms,
            },
        );
    }

    /// Возвращает домен, если запись ещё свежая.
    #[must_use]
    pub fn lookup(&self, ip: IpAddr, now_ms: u64) -> Option<&DomainName> {
        let entry = self.entries.get(&ip)?;
        if now_ms.saturating_sub(entry.inserted_ms) >= self.ttl_ms {
            return None;
        }
        Some(&entry.domain)
    }

    /// Удаляет устаревшие записи и возвращает их количество.
    pub fn purge(&mut self, now_ms: u64) -> usize {
        let ttl_ms = self.ttl_ms;
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now_ms.saturating_sub(entry.inserted_ms) < ttl_ms);
        before - self.entries.len()
    }

    /// Возвращает число записей, включая устаревшие до следующего `purge`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Возвращает true, если кэш пуст.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Полностью очищает кэш.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}
