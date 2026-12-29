//! Классификация домена потока по открытой части handshake.
//!
//! Источники домена: расширение server_name в TLS ClientHello, заголовок Host
//! или absolute-form request-target в HTTP/1.x и кэш resolver по IP назначения.
//! TLS не расшифровывается, тело HTTP не читается.
//!
//! Неизвестный, обрезанный или исключённый трафик даёт DomainMatch::Unknown:
//! для pipeline это решение direct, без мутации пакета.
//!
//! IP-литерал в Host или SNI доменом не считается: сегмент получает отдельный
//! исход NonDomain, поэтому кэш resolver не подменяет явно указанный адрес
//! чужим доменом.

use std::net::IpAddr;

use adpi_model::DomainName;
use adpi_packet::{extract_http_host, extract_sni, HttpError, TlsError};

use crate::traits::DomainResolver;

/// Порт HTTPS из MVP-набора.
pub const TLS_PORT: u16 = 443;

/// Порт HTTP из MVP-набора.
pub const HTTP_PORT: u16 = 80;

/// Максимум байт, которые условная пересборка хранит для одного потока.
pub const MAX_HANDSHAKE_BYTES: usize = 8 * 1024;

/// Максимум фрагментов, из которых собирается один handshake.
const MAX_HANDSHAKE_FRAGMENTS: usize = 16;

/// Канонический домен потока.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainMatch {
    /// Домен извлечён и нормализован.
    Known(DomainName),
    /// Домена нет: трафик идёт direct.
    Unknown,
}

impl DomainMatch {
    /// Возвращает true, когда домен известен.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        matches!(self, Self::Known(_))
    }

    /// Возвращает true, когда домен определить не удалось.
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// Возвращает канонический домен, если он известен.
    #[must_use]
    pub fn domain(&self) -> Option<&DomainName> {
        match self {
            Self::Known(domain) => Some(domain),
            Self::Unknown => None,
        }
    }
}

/// Откуда взят домен потока.
///
/// Метка нужна для аудита: запись классификации объясняет решение, не раскрывая
/// payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassificationEvidence {
    /// SNI из ClientHello, уместившегося в один TCP-сегмент.
    TlsSni,
    /// SNI после условной пересборки нескольких TCP-сегментов.
    TlsSniReassembled,
    /// Host или absolute-form authority из одного TCP-сегмента.
    HttpHost,
    /// Host после условной пересборки нескольких TCP-сегментов.
    HttpHostReassembled,
    /// Домен из кэша resolver по IP назначения.
    ResolverCache,
    /// Домен не определён.
    None,
}

impl ClassificationEvidence {
    /// Стабильная метка для аудита и логов.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::TlsSni => "tls_sni",
            Self::TlsSniReassembled => "tls_sni_reassembled",
            Self::HttpHost => "http_host",
            Self::HttpHostReassembled => "http_host_reassembled",
            Self::ResolverCache => "resolver_cache",
            Self::None => "none",
        }
    }

    /// Возвращает true, когда домен получен после пересборки сегментов.
    #[must_use]
    pub const fn is_reassembled(self) -> bool {
        matches!(self, Self::TlsSniReassembled | Self::HttpHostReassembled)
    }

    /// Помечает доказательство как полученное пересборкой.
    #[must_use]
    pub const fn reassembled(self) -> Self {
        match self {
            Self::TlsSni => Self::TlsSniReassembled,
            Self::HttpHost => Self::HttpHostReassembled,
            other => other,
        }
    }
}

/// Результат классификации одного потока.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    /// Канонический домен или его отсутствие.
    pub domain: DomainMatch,
    /// Источник домена.
    pub evidence: ClassificationEvidence,
}

impl Classification {
    /// Создаёт классификацию без домена.
    #[must_use]
    pub const fn unknown() -> Self {
        Self {
            domain: DomainMatch::Unknown,
            evidence: ClassificationEvidence::None,
        }
    }

    /// Создаёт классификацию с известным доменом и источником.
    #[must_use]
    pub const fn known(domain: DomainName, evidence: ClassificationEvidence) -> Self {
        Self {
            domain: DomainMatch::Known(domain),
            evidence,
        }
    }

    /// Возвращает канонический домен, если он известен.
    #[must_use]
    pub fn domain(&self) -> Option<&DomainName> {
        self.domain.domain()
    }

    /// Возвращает true, когда домен известен.
    #[must_use]
    pub const fn is_known(&self) -> bool {
        self.domain.is_known()
    }

    /// Помечает домен как полученный пересборкой сегментов.
    #[must_use]
    pub const fn reassembled(mut self) -> Self {
        self.evidence = self.evidence.reassembled();
        self
    }
}

impl Default for Classification {
    fn default() -> Self {
        Self::unknown()
    }
}

/// RakNet offline message magic bytes (`00 ff ff 00 fe fe fe fe fd fd fd fd 12 34 56 78`).
const RAKNET_OFFLINE_MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];

/// STUN magic cookie (`0x2112a442`, RFC 5389 / RFC 8489).
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

/// Protocol class for raw-IP / high-port UDP datagrams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UdpProtoClass {
    /// QUIC v1 Initial long-header datagram.
    Quic,
    /// STUN control/binding message.
    Stun,
    /// Discord voice IP-discovery message (74+ bytes, type `0x0001`, length `0x0046`).
    DiscordIpDiscovery,
    /// RakNet offline handshake / unconnected ping.
    RakNet,
    /// Unclassified or regular media/data UDP datagram.
    #[default]
    Unknown,
}

impl UdpProtoClass {
    /// Stable metric/log label for this UDP protocol class.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Quic => "quic",
            Self::Stun => "stun",
            Self::DiscordIpDiscovery => "discord_ip_discovery",
            Self::RakNet => "raknet",
            Self::Unknown => "unknown",
        }
    }

    /// Returns true for discovery/handshake datagrams that announce a voice or
    /// game UDP flow (`Stun`, `DiscordIpDiscovery`, `RakNet`).
    #[must_use]
    pub const fn is_voice_discovery(self) -> bool {
        matches!(self, Self::Stun | Self::DiscordIpDiscovery | Self::RakNet)
    }

    /// Returns true for voice-session discovery classes (`Stun`, `DiscordIpDiscovery`).
    #[must_use]
    pub const fn is_voice(self) -> bool {
        matches!(self, Self::Stun | Self::DiscordIpDiscovery)
    }
}

/// Classifies a raw-IP UDP payload into a coarse protocol class.
///
/// Order matters: Discord IP discovery and STUN are checked before RakNet, and
/// QUIC v1 Initial requires a full 1200-byte long-header datagram with version 1.
#[must_use]
pub fn classify_udp_payload(dst_port: u16, payload: &[u8]) -> UdpProtoClass {
    if payload.len() >= 74
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[2] == 0x00
        && payload[3] == 0x46
    {
        return UdpProtoClass::DiscordIpDiscovery;
    }
    if payload.len() >= 20
        && payload[0] & 0xc0 == 0
        && payload[1] != 0
        && payload[4..8] == STUN_MAGIC_COOKIE
    {
        return UdpProtoClass::Stun;
    }
    if (payload.len() >= 18
        && matches!(payload[0], 0x05 | 0x07)
        && payload[1..17] == RAKNET_OFFLINE_MAGIC)
        || (payload.len() >= 25
            && matches!(payload[0], 0x01 | 0x02)
            && payload[9..25] == RAKNET_OFFLINE_MAGIC)
    {
        return UdpProtoClass::RakNet;
    }
    if dst_port == TLS_PORT
        && payload.len() >= 1_200
        && (payload[0] & 0xf0) == 0xc0
        && payload[1..5] == 0x0000_0001u32.to_be_bytes()
    {
        return UdpProtoClass::Quic;
    }
    UdpProtoClass::Unknown
}

/// Классифицирует payload одного TCP-сегмента без пересборки.
///
/// Порт определяет протокол: 443 — TLS, 80 — HTTP. Любой другой порт, обрезанный
/// или чужой payload даёт Unknown. Функция полезна для одиночного сегмента;
/// пересборку выполняет таблица потоков.
#[must_use]
pub fn classify_payload(dst_port: u16, payload: &[u8]) -> Classification {
    match segment_outcome(dst_port, payload) {
        SegmentOutcome::Known(classification) => classification,
        SegmentOutcome::Incomplete | SegmentOutcome::NonDomain | SegmentOutcome::Unclassified => {
            Classification::unknown()
        }
    }
}

/// Классифицирует поток по кэшу resolver, игнорируя свежесть записи.
///
/// Функция не передаёт время наблюдения, поэтому TTL кэша не проверяется:
/// устаревшая запись вернётся как актуальная. В pipeline используйте
/// classify_by_ip_at, иначе поток может получить чужой домен.
///
/// Используется как резервный источник: SNI и Host всегда важнее. Resolver не
/// делает сетевых запросов, поэтому вызов детерминирован.
#[must_use]
pub fn classify_by_ip(resolver: &dyn DomainResolver, ip: IpAddr) -> Classification {
    match resolver.by_ip(ip) {
        Some(domain) => Classification::known(domain, ClassificationEvidence::ResolverCache),
        None => Classification::unknown(),
    }
}

/// Классифицирует по resolver с учётом TTL и времени наблюдения.
///
/// now_ms — epoch-время, по которому resolver решает, свежа ли запись. Если
/// wall clock недоступен, вызывающий обязан пропустить fallback: подставить 0
/// вместо времени нельзя, иначе свежесть будет неизвестна, а запись покажется
/// древней или, наоборот, актуальной.
#[must_use]
pub fn classify_by_ip_at(resolver: &dyn DomainResolver, ip: IpAddr, now_ms: u64) -> Classification {
    match resolver.by_ip_at(ip, now_ms) {
        Some(domain) => Classification::known(domain, ClassificationEvidence::ResolverCache),
        None => Classification::unknown(),
    }
}

/// Итог разбора payload одного сегмента.
pub(crate) enum SegmentOutcome {
    /// Домен извлечён.
    Known(Classification),
    /// Payload — валидный префикс handshake, нужны следующие сегменты.
    Incomplete,
    /// Handshake разобран, но имя хоста — IP-литерал, а не домен.
    ///
    /// Такой сегмент не даёт домена и не должен попадать в resolver fallback:
    /// явно указанный адрес важнее кэша, привязанного к IP назначения.
    NonDomain,
    /// Из этих байтов домен уже не извлечь.
    Unclassified,
}

/// Разбирает payload одного сегмента с учётом порта.
pub(crate) fn segment_outcome(dst_port: u16, payload: &[u8]) -> SegmentOutcome {
    match dst_port {
        TLS_PORT => match extract_sni(payload) {
            Ok(host) => known(host, ClassificationEvidence::TlsSni),
            Err(TlsError::Truncated) => SegmentOutcome::Incomplete,
            Err(_) => SegmentOutcome::Unclassified,
        },
        HTTP_PORT => match extract_http_host(payload) {
            Ok(host) => known(host, ClassificationEvidence::HttpHost),
            Err(HttpError::Truncated) => SegmentOutcome::Incomplete,
            Err(HttpError::IpLiteral) => SegmentOutcome::NonDomain,
            Err(_) => SegmentOutcome::Unclassified,
        },
        _ => SegmentOutcome::Unclassified,
    }
}

/// Нормализует найденное имя хоста; непригодное имя даёт Unclassified.
///
/// IP-литерал — это не «мусор», а законченный ответ без домена, поэтому он
/// получает отдельный исход NonDomain.
fn known(host: &str, evidence: ClassificationEvidence) -> SegmentOutcome {
    if is_ip_literal(host) {
        return SegmentOutcome::NonDomain;
    }
    match DomainName::parse(host) {
        Ok(domain) => SegmentOutcome::Known(Classification::known(domain, evidence)),
        Err(_) => SegmentOutcome::Unclassified,
    }
}

/// true, когда имя хоста — IP-литерал в одной из authority-форм.
///
/// Хвостовая точка допустима и в FQDN, и в записи адреса, а IPv6-литерал может
/// прийти в скобках и с портом: "1.2.3.4.", "[::1]", "[2001:db8::1]:8443".
/// Такие значения не домены, хотя DomainName::parse способен принять
/// "1.2.3.4." за имя.
fn is_ip_literal(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let candidate = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((inner, tail)) => {
                let port = tail.strip_prefix(':').unwrap_or(tail);
                if !tail.is_empty()
                    && (port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()))
                {
                    return false;
                }
                inner
            }
            None => return false,
        },
        None => host,
    };
    candidate.parse::<IpAddr>().is_ok()
}

/// Один фрагмент handshake: байты и их смещение от origin.
#[derive(Debug)]
struct Fragment {
    offset: u32,
    bytes: Vec<u8>,
}

/// Условная пересборка handshake из нескольких TCP-сегментов.
///
/// Буфер ограничен MAX_HANDSHAKE_BYTES и MAX_HANDSHAKE_FRAGMENTS. Фрагменты
/// хранятся по смещению от origin, поэтому перестановка и повторная доставка не
/// меняют результат. Совпадающий повтор с тем же смещением может удлинить
/// фрагмент, расхождение байтов прекращает пересборку. Перекрытия фрагментов
/// с разными смещениями разрешаются в пользу меньшего смещения. Когда
/// лимит исчерпан, буфер освобождается вместе с ёмкостью Vec и поток больше не
/// пересобирается — он уходит direct.
#[derive(Debug)]
pub(crate) struct HandshakeBuffer {
    fragments: Vec<Fragment>,
    merged: Vec<u8>,
    buffered: usize,
    gave_up: bool,
}

impl HandshakeBuffer {
    /// Создаёт пустой буфер без аллокаций.
    pub(crate) const fn new() -> Self {
        Self {
            fragments: Vec::new(),
            merged: Vec::new(),
            buffered: 0,
            gave_up: false,
        }
    }

    /// Возвращает true, пока буфер принимает фрагменты.
    pub(crate) const fn accepting(&self) -> bool {
        !self.gave_up
    }

    /// Возвращает непрерывный префикс handshake.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.merged
    }

    /// Возвращает количество принятых байт, включая несобранные фрагменты.
    pub(crate) const fn buffered_len(&self) -> usize {
        self.buffered
    }

    /// Возвращает true, когда в буфере есть незавершённый handshake.
    pub(crate) fn has_pending(&self) -> bool {
        !self.fragments.is_empty()
    }

    /// Добавляет фрагмент и пересобирает непрерывный префикс.
    ///
    /// Возвращает false, если фрагмент не добавляет байтов, конфликтует
    /// с известным фрагментом или превышает лимит. При конфликте или
    /// превышении лимита буфер освобождается и пересборка прекращается.
    pub(crate) fn insert(&mut self, offset: u32, payload: &[u8]) -> bool {
        if self.gave_up || payload.is_empty() {
            return false;
        }
        let existing = self
            .fragments
            .iter()
            .position(|fragment| fragment.offset == offset);
        let mut added = payload.len();
        if let Some(index) = existing {
            let bytes = &self.fragments[index].bytes;
            let overlap = bytes.len().min(payload.len());
            if bytes[..overlap] != payload[..overlap] {
                self.clear();
                self.gave_up = true;
                return false;
            }
            added -= overlap;
            if added == 0 {
                return false;
            }
        }
        if (existing.is_none() && self.fragments.len() >= MAX_HANDSHAKE_FRAGMENTS)
            || self.buffered.saturating_add(added) > MAX_HANDSHAKE_BYTES
        {
            self.clear();
            self.gave_up = true;
            return false;
        }

        if let Some(index) = existing {
            self.fragments[index]
                .bytes
                .extend_from_slice(&payload[payload.len() - added..]);
        } else {
            self.fragments.push(Fragment {
                offset,
                bytes: payload.to_vec(),
            });
            self.fragments.sort_by_key(|fragment| fragment.offset);
        }
        self.buffered += added;
        self.rebuild();

        true
    }

    /// Освобождает накопленные байты и ёмкость буферов.
    ///
    /// Именно Vec::new, а не Vec::clear: после успешной классификации или
    /// отказа от пересборки запись не должна удерживать до 8 KiB capacity до
    /// истечения TTL.
    pub(crate) fn clear(&mut self) {
        self.fragments = Vec::new();
        self.merged = Vec::new();
        self.buffered = 0;
    }

    /// Склеивает непрерывный префикс фрагментов.
    fn rebuild(&mut self) {
        let mut merged = Vec::new();
        let mut end: Option<u32> = None;

        for fragment in &self.fragments {
            match end {
                None => {
                    merged.extend_from_slice(&fragment.bytes);
                    end = Some(fragment.offset.wrapping_add(fragment.bytes.len() as u32));
                }
                Some(current_end) => {
                    if fragment.offset > current_end {
                        // Разрыв: ждём недостающий сегмент.
                        break;
                    }
                    let overlap = current_end.wrapping_sub(fragment.offset) as usize;
                    if overlap < fragment.bytes.len() {
                        merged.extend_from_slice(&fragment.bytes[overlap..]);
                        end = Some(fragment.offset.wrapping_add(fragment.bytes.len() as u32));
                    }
                }
            }
        }

        if merged.len() > MAX_HANDSHAKE_BYTES {
            merged.truncate(MAX_HANDSHAKE_BYTES);
        }

        self.merged = merged;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_can_require_fresh_observation_time() {
        struct FreshResolver;
        impl DomainResolver for FreshResolver {
            fn by_ip(&self, _ip: IpAddr) -> Option<DomainName> {
                Some(DomainName::parse("stale.example").expect("valid domain"))
            }
            fn by_ip_at(&self, _ip: IpAddr, now_ms: u64) -> Option<DomainName> {
                (now_ms >= 100).then(|| DomainName::parse("fresh.example").expect("valid domain"))
            }
        }

        let stale = classify_by_ip_at(&FreshResolver, IpAddr::V4([192, 0, 2, 1].into()), 99);
        let fresh = classify_by_ip_at(&FreshResolver, IpAddr::V4([192, 0, 2, 1].into()), 100);
        assert!(!stale.is_known());
        assert_eq!(
            fresh.domain().map(DomainName::as_str),
            Some("fresh.example")
        );
    }

    #[test]
    fn ip_literal_authority_forms_are_non_domain() {
        for host in [
            "1.2.3.4",
            "1.2.3.4.",
            "[::1]",
            "[2001:db8::1]",
            "[2001:db8::1]:8443",
            "2001:db8::1",
            "::1",
        ] {
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            assert!(
                matches!(
                    segment_outcome(HTTP_PORT, request.as_bytes()),
                    SegmentOutcome::NonDomain
                ),
                "Host {host} must be a non-domain segment"
            );
            assert!(
                matches!(
                    known(host, ClassificationEvidence::TlsSni),
                    SegmentOutcome::NonDomain
                ),
                "SNI {host} must be a non-domain segment"
            );
        }
        assert!(matches!(
            known("example.com.", ClassificationEvidence::HttpHost),
            SegmentOutcome::Known(_)
        ));
        assert!(matches!(
            known("bad_host.example", ClassificationEvidence::TlsSni),
            SegmentOutcome::Unclassified
        ));
    }

    #[test]
    fn clear_releases_handshake_capacity() {
        let mut buffer = HandshakeBuffer::new();
        assert!(buffer.insert(0, &[0u8; 1_024]));
        assert!(buffer.fragments.capacity() >= 1);
        assert!(buffer.merged.capacity() >= 1_024);

        buffer.clear();

        assert_eq!(buffer.buffered_len(), 0);
        assert!(!buffer.has_pending());
        assert_eq!(buffer.fragments.capacity(), 0);
        assert_eq!(buffer.merged.capacity(), 0);
    }

    #[test]
    fn longer_retransmission_uses_only_remaining_byte_budget_at_fragment_limit() {
        let mut buffer = HandshakeBuffer::new();
        let other_fragments = MAX_HANDSHAKE_FRAGMENTS - 1;
        let max_first_len = MAX_HANDSHAKE_BYTES - other_fragments;
        for offset in max_first_len..MAX_HANDSHAKE_BYTES {
            assert!(buffer.insert(offset as u32, &[1]));
        }
        let payload = vec![0; max_first_len + 1];
        assert!(buffer.insert(0, &payload[..12]));
        assert!(buffer.insert(0, &payload[..max_first_len]));
        assert_eq!(buffer.buffered_len(), MAX_HANDSHAKE_BYTES);
        assert_eq!(buffer.bytes().len(), MAX_HANDSHAKE_BYTES);
        assert!(!buffer.insert(0, &payload));
        assert!(!buffer.accepting());
    }

    #[test]
    fn give_up_releases_handshake_capacity() {
        let mut buffer = HandshakeBuffer::new();
        let payload = [0u8; 1_024];
        for index in 0..8 {
            assert!(buffer.insert(index * payload.len() as u32, &payload));
        }
        assert_eq!(buffer.buffered_len(), MAX_HANDSHAKE_BYTES);

        assert!(
            !buffer.insert(8 * payload.len() as u32, &payload),
            "the byte limit is exceeded"
        );
        assert!(!buffer.accepting());
        assert_eq!(buffer.buffered_len(), 0);
        assert!(!buffer.has_pending());
        assert_eq!(buffer.fragments.capacity(), 0);
        assert_eq!(buffer.merged.capacity(), 0);
    }
}
