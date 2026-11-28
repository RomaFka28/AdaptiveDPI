//! Таблица активных потоков: TTL, ограниченный размер, однократное решение.
//!
//! Запись хранит пятикортеж, время жизни, счётчики и классификацию. Записи
//! старше TTL лениво удаляются: для lookup они уже невидимы, а prune и нехватка
//! места освобождают память.
//!
//! Когда таблица заполнена живыми потоками, новый поток не создаётся:
//! вызывающий обязан отправить пакет direct. Живая запись никогда не вытесняется,
//! иначе активное соединение потеряло бы своё решение и могло быть мутировано
//! повторно.
//!
//! Время приходит параметром now, поэтому тесты двигают только FakeClock: ни
//! sleep, ни системных часов внутри таблицы нет.

use std::collections::HashMap;
use std::time::Duration;

use adpi_model::{DomainName, FlowKey};

use crate::classify::{
    segment_outcome, Classification, HandshakeBuffer, SegmentOutcome, HTTP_PORT, TLS_PORT,
};

/// Ёмкость таблицы по умолчанию: примерно столько одновременных соединений
/// держит браузер с десятком вкладок.
pub const DEFAULT_FLOW_CAPACITY: usize = 4_096;

/// Idle TTL по умолчанию: поток без пакетов дольше двух минут считается закрытым.
pub const DEFAULT_FLOW_TTL: Duration = Duration::from_secs(120);

/// Настройки таблицы потоков.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowTableConfig {
    /// Максимальное число одновременно отслеживаемых потоков.
    pub capacity: usize,
    /// Время жизни записи без пакетов.
    pub ttl: Duration,
}

impl FlowTableConfig {
    /// Создаёт настройки из ёмкости и TTL.
    #[must_use]
    pub const fn new(capacity: usize, ttl: Duration) -> Self {
        Self { capacity, ttl }
    }
}

impl Default for FlowTableConfig {
    fn default() -> Self {
        Self::new(DEFAULT_FLOW_CAPACITY, DEFAULT_FLOW_TTL)
    }
}

/// Что один вызов сделал с классификацией потока.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowUpdate {
    /// Домен потока определён впервые; пакет можно мутировать.
    Classified,
    /// Поток уже классифицирован или данных пока недостаточно: пакет идёт direct.
    Unchanged,
    /// Таблица заполнена живыми потоками: поток не отслеживается, пакет идёт direct.
    Overflow,
}

/// Один отслеживаемый поток.
#[derive(Debug)]
pub struct FlowEntry {
    key: FlowKey,
    first_seen: Duration,
    last_seen: Duration,
    segments: u64,
    classification: Option<Classification>,
    handshake: HandshakeBuffer,
}

impl FlowEntry {
    /// Создаёт запись потока, впервые увиденного в момент now.
    fn new(key: FlowKey, now: Duration) -> Self {
        Self {
            key,
            first_seen: now,
            last_seen: now,
            segments: 0,
            classification: None,
            handshake: HandshakeBuffer::new(),
        }
    }

    /// Возвращает пятикортеж потока.
    #[must_use]
    pub const fn key(&self) -> FlowKey {
        self.key
    }

    /// Возвращает момент первого пакета потока.
    #[must_use]
    pub const fn first_seen(&self) -> Duration {
        self.first_seen
    }

    /// Возвращает момент последнего пакета потока.
    #[must_use]
    pub const fn last_seen(&self) -> Duration {
        self.last_seen
    }

    /// Возвращает число обработанных TCP-сегментов.
    #[must_use]
    pub const fn segments(&self) -> u64 {
        self.segments
    }

    /// Возвращает сохранённую классификацию, если она уже есть.
    #[must_use]
    pub fn classification(&self) -> Option<&Classification> {
        self.classification.as_ref()
    }

    /// Возвращает канонический домен потока, если он известен.
    #[must_use]
    pub fn domain(&self) -> Option<&DomainName> {
        self.classification
            .as_ref()
            .and_then(Classification::domain)
    }

    /// Возвращает true, когда домен потока уже известен.
    #[must_use]
    pub fn is_classified(&self) -> bool {
        self.classification
            .as_ref()
            .is_some_and(Classification::is_known)
    }

    /// Возвращает число байт, удерживаемых условной пересборкой.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.handshake.buffered_len()
    }

    /// Возвращает true, когда в потоке есть незавершённый handshake.
    #[must_use]
    pub fn has_pending_handshake(&self) -> bool {
        self.handshake.has_pending()
    }

    /// Обрабатывает один TCP-сегмент и возвращает итог для классификации.
    ///
    /// Полный ClientHello или HTTP-запрос в одном сегменте классифицируется
    /// сразу. Если сегмент — валидный префикс handshake, он попадает в
    /// ограниченный буфер пересборки; домен появится, когда придут недостающие
    /// сегменты. После первого известного домена поток не классифицируется
    /// повторно: дубликат или ретрансмиссия не создают вторую мутацию.
    pub fn observe_segment(&mut self, seq: u32, payload: &[u8]) -> FlowUpdate {
        self.segments = self.segments.saturating_add(1);

        if self.is_classified() || payload.is_empty() {
            return FlowUpdate::Unchanged;
        }

        let port = self.key.dst_port;

        if let SegmentOutcome::Known(classification) = segment_outcome(port, payload) {
            return self.record(classification);
        }

        if !matches!(port, TLS_PORT | HTTP_PORT) || !self.handshake.accepting() {
            return FlowUpdate::Unchanged;
        }
        if !self.handshake.insert(seq, payload) {
            return FlowUpdate::Unchanged;
        }

        let merged = segment_outcome(port, self.handshake.bytes());
        match merged {
            SegmentOutcome::Known(classification) => self.record(classification.reassembled()),
            SegmentOutcome::Incomplete | SegmentOutcome::Unclassified => FlowUpdate::Unchanged,
        }
    }

    /// Сохраняет классификацию, не переписывая уже известный домен.
    fn record(&mut self, classification: Classification) -> FlowUpdate {
        if self.is_classified() {
            return FlowUpdate::Unchanged;
        }

        let first_domain = classification.is_known();
        let changed = self.classification.as_ref() != Some(&classification);
        self.classification = Some(classification);

        if first_domain {
            // Домен известен: пересобранные байты больше не нужны.
            self.handshake.clear();
        }

        if changed && first_domain {
            FlowUpdate::Classified
        } else {
            FlowUpdate::Unchanged
        }
    }

    /// Отмечает активность потока.
    fn touch(&mut self, now: Duration) {
        self.last_seen = now;
    }

    /// Возвращает true, когда запись истекла по TTL.
    fn is_expired(&self, now: Duration, ttl: Duration) -> bool {
        now.saturating_sub(self.last_seen) >= ttl
    }
}

/// Таблица потоков с TTL и ограниченным размером.
#[derive(Debug)]
pub struct FlowTable {
    config: FlowTableConfig,
    entries: HashMap<FlowKey, FlowEntry>,
}

impl FlowTable {
    /// Создаёт пустую таблицу с заданными настройками.
    #[must_use]
    pub fn new(config: FlowTableConfig) -> Self {
        Self {
            config,
            entries: HashMap::new(),
        }
    }

    /// Возвращает ёмкость таблицы.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.config.capacity
    }

    /// Возвращает idle TTL записей.
    #[must_use]
    pub const fn ttl(&self) -> Duration {
        self.config.ttl
    }

    /// Возвращает число записей, включая истёкшие до prune.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Возвращает true, когда таблица пуста.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Возвращает запись потока, создавая её при необходимости.
    ///
    /// Истёкшая запись освобождается и создаётся заново. Если после этого
    /// таблица всё ещё заполнена живыми потоками, возвращается None: поток не
    /// отслеживается, и вызывающий обязан отправить пакет direct.
    pub fn get_or_create(&mut self, key: FlowKey, now: Duration) -> Option<&mut FlowEntry> {
        let expired = self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.is_expired(now, self.config.ttl));
        if expired {
            self.entries.remove(&key);
        }

        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.config.capacity {
                self.prune(now);
                if self.entries.len() >= self.config.capacity {
                    return None;
                }
            }
            self.entries.insert(key, FlowEntry::new(key, now));
        }

        let entry = self.entries.get_mut(&key)?;
        entry.touch(now);
        Some(entry)
    }

    /// Возвращает живую запись без создания и без продления TTL.
    #[must_use]
    pub fn lookup(&self, key: &FlowKey, now: Duration) -> Option<&FlowEntry> {
        self.entries
            .get(key)
            .filter(|entry| !entry.is_expired(now, self.config.ttl))
    }

    /// Сохраняет классификацию потока, создавая запись при необходимости.
    ///
    /// Известный домен записывается один раз: последующие вызовы не меняют
    /// решение. Неизвестная классификация может быть позже заменена известным
    /// доменом, но не наоборот.
    pub fn update(
        &mut self,
        key: FlowKey,
        now: Duration,
        classification: Classification,
    ) -> FlowUpdate {
        match self.get_or_create(key, now) {
            Some(entry) => entry.record(classification),
            None => FlowUpdate::Overflow,
        }
    }

    /// Удаляет запись потока и возвращает её.
    pub fn remove(&mut self, key: &FlowKey) -> Option<FlowEntry> {
        self.entries.remove(key)
    }

    /// Удаляет истёкшие записи и возвращает их число.
    pub fn prune(&mut self, now: Duration) -> usize {
        let ttl = self.config.ttl;
        let before = self.entries.len();
        self.entries.retain(|_, entry| !entry.is_expired(now, ttl));
        before - self.entries.len()
    }
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new(FlowTableConfig::default())
    }
}
