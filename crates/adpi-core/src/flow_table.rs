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
    segment_outcome, Classification, HandshakeBuffer, SegmentOutcome, UdpProtoClass, HTTP_PORT,
    MAX_HANDSHAKE_BYTES, TLS_PORT,
};

/// Ёмкость таблицы по умолчанию: примерно столько одновременных соединений
/// держит браузер с десятком вкладок.
pub const DEFAULT_FLOW_CAPACITY: usize = 4_096;

/// Idle TTL по умолчанию: поток без пакетов дольше двух минут считается закрытым.
pub const DEFAULT_FLOW_TTL: Duration = Duration::from_secs(120);

/// Окно sequence number от начала данных (ISN+1), в котором принимаются
/// сегменты для классификации и пересборки.
///
/// Окно совпадает с лимитом буфера: ни один сегмент вне первых
/// MAX_HANDSHAKE_BYTES байт потока не может попасть в пересборку.
const MAX_SEQUENCE_WINDOW: u32 = MAX_HANDSHAKE_BYTES as u32;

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
    /// Хотя бы один исходящий сегмент с payload: TCP уже не на этапе connect.
    payload_seen: bool,
    data_packets: u32,
    classification: Option<Classification>,
    /// Sequence number первого байта данных (ISN+1); None до наблюдения SYN.
    origin: Option<u32>,
    /// MSS, объявленный клиентом в SYN.
    /// MSS, объявленный сервером в SYN-ACK.
    server_mss: Option<u16>,
    handshake: HandshakeBuffer,
    /// Protocol class observed for raw-IP UDP flows.
    udp_proto_class: Option<UdpProtoClass>,
    /// True once at least one inbound server reply has been seen on a voice UDP flow.
    udp_voice_reply_seen: bool,
    /// Accumulated UDP loss observations while not suppressed.
    udp_loss_count: u32,
    /// Suppresses further loss penalties for voice UDP flows after the first reply.
    udp_loss_suppressed: bool,
}

impl FlowEntry {
    /// Создаёт запись потока, впервые увиденного в момент now.
    fn new(key: FlowKey, now: Duration) -> Self {
        Self {
            key,
            first_seen: now,
            last_seen: now,
            segments: 0,
            payload_seen: false,
            data_packets: 0,
            classification: None,
            origin: None,
            server_mss: None,
            handshake: HandshakeBuffer::new(),
            udp_proto_class: None,
            udp_voice_reply_seen: false,
            udp_loss_count: 0,
            udp_loss_suppressed: false,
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

    /// Учитывает клиентский TCP-сегмент с payload и возвращает счётчик.
    ///
    /// Счётчик монотонно растёт в пределах одной записи потока: SYN/FIN/RST
    /// не сбрасывают его, а новый пятикортеж начинается с новой записи
    /// (reset_reused_flow удаляет старую). Пустой payload не считается
    /// данными. Насыщение на `u32::MAX` защищает долгий поток от переполнения.
    pub fn observe_data_packet(&mut self, payload_len: usize) -> u32 {
        if payload_len > 0 {
            self.data_packets = self.data_packets.saturating_add(1);
        }
        self.data_packets
    }

    /// Возвращает true, если по потоку уже уходил сегмент с payload.
    ///
    /// Такой поток прошёл TCP-соединение: RST на нём — не отказ в connect.
    #[must_use]
    pub const fn has_payload(&self) -> bool {
        self.payload_seen
    }

    /// Помечает, что по потоку уже уходил payload.
    pub fn mark_payload_seen(&mut self) {
        self.payload_seen = true;
    }

    /// Возвращает число клиентских сегментов с payload.
    #[must_use]
    pub const fn data_packets(&self) -> u32 {
        self.data_packets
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

    /// Records the observed raw-IP UDP protocol class for this flow.
    ///
    /// A previously classified voice class (`Stun` / `DiscordIpDiscovery`) is
    /// never downgraded to a non-voice class.
    pub fn observe_udp_proto_class(&mut self, class: UdpProtoClass) {
        if self.is_udp_voice() && !class.is_voice() {
            return;
        }
        if class != UdpProtoClass::Unknown {
            self.udp_proto_class = Some(class);
        } else if self.udp_proto_class.is_none() {
            self.udp_proto_class = Some(UdpProtoClass::Unknown);
        }
    }

    /// Returns the observed raw-IP UDP protocol class, if any.
    #[must_use]
    pub const fn udp_proto_class(&self) -> Option<UdpProtoClass> {
        self.udp_proto_class
    }

    /// Returns true when this flow was classified as a voice UDP flow
    /// (`Stun` or `DiscordIpDiscovery`).
    #[must_use]
    pub const fn is_udp_voice(&self) -> bool {
        matches!(
            self.udp_proto_class,
            Some(UdpProtoClass::Stun | UdpProtoClass::DiscordIpDiscovery)
        )
    }

    /// Returns true after the first inbound server reply was seen on this flow.
    #[must_use]
    pub const fn udp_voice_reply_seen(&self) -> bool {
        self.udp_voice_reply_seen
    }

    /// Returns true when loss counting/penalties are suppressed for this flow.
    #[must_use]
    pub const fn udp_loss_suppressed(&self) -> bool {
        self.udp_loss_suppressed
    }

    /// Returns the number of unsuppressed UDP loss events recorded on this flow.
    #[must_use]
    pub const fn udp_loss_count(&self) -> u32 {
        self.udp_loss_count
    }

    /// Observes an inbound server reply on a UDP flow.
    ///
    /// For voice UDP flows (`udp_voice`), the first reply disables loss
    /// counting/penalties so microphone or voice silence does not trigger false
    /// positives. Returns `true` only on the first reply for a voice flow.
    pub fn observe_udp_server_reply(&mut self) -> bool {
        if !self.is_udp_voice() {
            return false;
        }
        let first_voice_reply = !self.udp_voice_reply_seen;
        self.udp_voice_reply_seen = true;
        self.udp_loss_suppressed = true;
        self.udp_loss_count = 0;
        first_voice_reply
    }

    /// Records a UDP loss observation unless suppressed (e.g. after the first
    /// reply on a voice UDP flow). Returns `true` when the loss was counted.
    pub fn record_udp_loss(&mut self) -> bool {
        if self.udp_loss_suppressed {
            return false;
        }
        self.udp_loss_count = self.udp_loss_count.saturating_add(1);
        true
    }

    /// Клиентский SYN не задаёт MSS выпуска.
    ///
    /// Объявление в SYN описывает приёмник обратного направления, а не
    /// получателя клиентских сегментов. Метод сохранён как совместимый seam:
    /// значение намеренно не запоминается, и без SYN-ACK действует
    /// DEFAULT_MSS (1460).
    pub fn observe_client_mss(&mut self, _mss: Option<u16>) {}

    /// Запоминает MSS из серверного SYN-ACK.
    ///
    /// Значение приходит из входящего пакета, который pipeline получает как
    /// свидетельство: нулевое или отсутствующее значение только оставляет MSS
    /// неизвестным.
    pub fn observe_server_mss(&mut self, mss: Option<u16>) {
        if let Some(mss) = mss.filter(|mss| *mss > 0) {
            self.server_mss = Some(mss);
        }
    }

    /// Возвращает MSS, объявленный получателем клиентских сегментов.
    ///
    /// Только SYN-ACK описывает приёмник: объявление из клиентского SYN
    /// относится к обратному направлению и не должно ограничивать выпуск.
    /// Без SYN-ACK возвращается None, и pipeline применяет DEFAULT_MSS.
    #[must_use]
    pub const fn mss(&self) -> Option<u16> {
        self.server_mss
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

    pub(crate) fn accepts_handshake(&self) -> bool {
        self.handshake.accepting()
    }

    /// Запоминает ISN из SYN и вычисляет начало данных (ISN+1).
    ///
    /// Повторный SYN (ретрансмиссия) не сдвигает origin: байты уже принятого
    /// потока остаются в том же диапазоне sequence number. Метод ничего не
    /// классифицирует и не буферизует: SYN лишь разрешает последующую работу
    /// с данными.
    pub fn observe_syn(&mut self, seq: u32) -> FlowUpdate {
        if self.origin.is_none() {
            self.origin = Some(seq.wrapping_add(1));
        }
        FlowUpdate::Unchanged
    }

    /// Возвращает sequence number первого байта данных (ISN+1).
    ///
    /// None означает, что SYN не наблюдался: поток мог быть захвачен с
    /// середины, и классифицировать его нельзя.
    #[must_use]
    pub const fn origin(&self) -> Option<u32> {
        self.origin
    }

    /// Обрабатывает один TCP-сегмент и возвращает итог для классификации.
    ///
    /// Классификация возможна только после наблюдения SYN (observe_syn):
    /// origin задаёт ISN+1, и только байты в окне
    /// [origin, origin + MAX_HANDSHAKE_BYTES) участвуют в решении. Сегмент,
    /// который начинается не с origin, не классифицируется и не открывает
    /// новую пересборку: иначе потерянный первый сегмент позволил бы принять
    /// середину потока за начало handshake. Unknown-origin capture поэтому
    /// всегда даёт Unchanged, то есть direct.
    ///
    /// Полный ClientHello или HTTP-запрос, начинающийся ровно с origin,
    /// классифицируется сразу, если накопленный префикс ему не противоречит.
    /// Только Incomplete (валидный префикс) может
    /// начать пересборку; Unclassified payload в буфер не попадает. Уже
    /// начатую пересборку могут продолжить любые сегменты внутри окна, в том
    /// числе пришедшие не по порядку и не разбираемые по отдельности. После
    /// первого известного домена поток не классифицируется повторно:
    /// дубликат или ретрансмиссия не создают вторую мутацию. Сегмент с
    /// IP-литералом (NonDomain) сам по себе пересборку не начинает.
    pub fn observe_segment(&mut self, seq: u32, payload: &[u8]) -> FlowUpdate {
        self.segments = self.segments.saturating_add(1);
        if !payload.is_empty() {
            self.payload_seen = true;
        }

        if self.is_classified() || payload.is_empty() {
            return FlowUpdate::Unchanged;
        }

        let Some(origin) = self.origin else {
            return FlowUpdate::Unchanged;
        };
        let offset = seq.wrapping_sub(origin);
        if u64::from(offset).saturating_add(payload.len() as u64) > u64::from(MAX_SEQUENCE_WINDOW) {
            return FlowUpdate::Unchanged;
        }

        let port = self.key.dst_port;
        if !matches!(port, TLS_PORT | HTTP_PORT) || !self.handshake.accepting() {
            return FlowUpdate::Unchanged;
        }

        let continuation = self.handshake.has_pending();
        if offset != 0 && !continuation {
            return FlowUpdate::Unchanged;
        }

        let segment = segment_outcome(port, payload);
        match segment {
            SegmentOutcome::Known(classification) if !continuation => {
                return self.record(classification);
            }
            // Полный handshake не с начала потока станет доказательством
            // только после сборки непрерывного префикса от origin.
            SegmentOutcome::Known(_) | SegmentOutcome::Incomplete => {}
            // IP-литерал и нераспознанный payload могут только продолжить
            // существующую пересборку.
            SegmentOutcome::NonDomain | SegmentOutcome::Unclassified if !continuation => {
                return FlowUpdate::Unchanged;
            }
            SegmentOutcome::NonDomain | SegmentOutcome::Unclassified => {}
        }

        if !self.handshake.insert(offset, payload) {
            return FlowUpdate::Unchanged;
        }

        if let (0, SegmentOutcome::Known(classification)) = (offset, segment) {
            return self.record(classification);
        }

        let merged = segment_outcome(port, self.handshake.bytes());
        match merged {
            SegmentOutcome::Known(classification) => self.record(classification.reassembled()),
            SegmentOutcome::Incomplete
            | SegmentOutcome::NonDomain
            | SegmentOutcome::Unclassified => FlowUpdate::Unchanged,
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

    /// Помечает поток как отправивший payload, если запись уже есть.
    pub fn mark_payload_seen(&mut self, key: &FlowKey) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.mark_payload_seen();
        }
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

    /// Возвращает живую запись для изменения без создания и без продления TTL.
    ///
    /// Нужен входящему SYN-ACK: он уточняет MSS уже отслеживаемого потока, но
    /// не создаёт запись, не становится pin'ом и не меняет решение.
    pub fn entry_mut(&mut self, key: &FlowKey, now: Duration) -> Option<&mut FlowEntry> {
        let ttl = self.config.ttl;
        self.entries
            .get_mut(key)
            .filter(|entry| !entry.is_expired(now, ttl))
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
    ///
    /// Явная запись доверенного решения принимается только после наблюдённого
    /// SYN. Поток без origin остаётся Unknown, даже если вызывающий получил
    /// домен из resolver-кэша.
    pub fn update(
        &mut self,
        key: FlowKey,
        now: Duration,
        classification: Classification,
    ) -> FlowUpdate {
        match self.get_or_create(key, now) {
            Some(entry) if entry.origin().is_some() => entry.record(classification),
            Some(_) => FlowUpdate::Unchanged,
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
