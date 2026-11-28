//! In-memory resolver: детерминированная замена Windows DNS-кэша.
//!
//! Реализация нужна для MVP и тестов: она ничего не запрашивает по сети, не
//! читает системный кэш и не зависит от машины. Windows DNS cache появится
//! отдельной задачей, как ещё одна реализация трейта DomainResolver.

use std::collections::HashMap;
use std::net::IpAddr;

use adpi_model::DomainName;

use crate::traits::DomainResolver;

/// Resolver, который отвечает только по заранее заполненной таблице.
#[derive(Clone, Debug, Default)]
pub struct InMemoryResolver {
    entries: HashMap<IpAddr, DomainName>,
}

impl InMemoryResolver {
    /// Создаёт пустую таблицу.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Связывает IP с доменом и возвращает прежнее значение.
    ///
    /// Домен принимается только каноническим типом DomainName, поэтому
    /// нормализация происходит один раз при записи.
    pub fn insert(&mut self, ip: IpAddr, domain: DomainName) -> Option<DomainName> {
        self.entries.insert(ip, domain)
    }

    /// Удаляет связь и возвращает прежний домен.
    pub fn remove(&mut self, ip: &IpAddr) -> Option<DomainName> {
        self.entries.remove(ip)
    }

    /// Удаляет все связи.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Возвращает число известных адресов.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Возвращает true, когда таблица пуста.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl DomainResolver for InMemoryResolver {
    fn by_ip(&self, ip: IpAddr) -> Option<DomainName> {
        self.entries.get(&ip).cloned()
    }
}
