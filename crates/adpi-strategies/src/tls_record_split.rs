//! TLS record split: делит ClientHello на два TCP-сегмента внутри первой
//! TLS-записи.

use adpi_model::PacketRecord;
use adpi_packet::{PacketView, TCP_FLAG_PSH};

use crate::plan::{self, TransformPlan};
use crate::ProfileError;

/// Длина заголовка TLS-записи.
const TLS_RECORD_HEADER_LEN: usize = 5;
/// ContentType handshake.
const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// HandshakeType client_hello.
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Минимальная поддерживаемая legacy-версия TLS.
const TLS_VERSION_MIN: u16 = 0x0301;
/// Максимальная поддерживаемая legacy-версия TLS.
const TLS_VERSION_MAX: u16 = 0x0303;

/// Проверенные параметры TLS record split.
///
/// Поле закрыто: значение можно получить только через `new`, поэтому
/// некорректный параметр не попадает в преобразование. Интегратор заполняет
/// профиль из уже провалидированного `StrategyConfig`.
///
/// `split_at` отсчитывается от payload TLS-записи, то есть после её
/// пятибайтового заголовка; граница TCP-сегмента равна `5 + split_at`.
/// Значение проверяется только на верхнюю границу профиля: если оно не меньше
/// длины фактической записи, преобразование не применяется и план остаётся
/// Direct (offset inert).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsRecordSplitProfile {
    split_at: usize,
}

impl TlsRecordSplitProfile {
    /// Максимальное смещение внутри TLS-записи.
    pub const MAX_SPLIT_AT: usize = 16_384;

    /// Создаёт профиль со смещением `split_at` от начала payload записи.
    ///
    /// # Errors
    ///
    /// Возвращает `ProfileError::ZeroSplit` для нуля и
    /// `ProfileError::SplitTooLarge` выше `MAX_SPLIT_AT`.
    pub fn new(split_at: usize) -> Result<Self, ProfileError> {
        if split_at == 0 {
            return Err(ProfileError::ZeroSplit);
        }
        if split_at > Self::MAX_SPLIT_AT {
            return Err(ProfileError::SplitTooLarge);
        }
        Ok(Self { split_at })
    }

    /// Возвращает смещение от начала payload TLS-записи (после record header).
    ///
    /// Смещение может быть больше длины конкретного ClientHello; тогда
    /// стратегия возвращает Direct и offset не влияет на трафик.
    #[must_use]
    pub const fn split_at(&self) -> usize {
        self.split_at
    }
}

/// Разобранная первая TLS-запись ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClientHelloRecord {
    /// Длина payload TLS-записи без пятибайтового заголовка.
    pub(crate) record_len: usize,
}

/// Возвращает первую TLS-запись, если пакет содержит ровно один полный
/// ClientHello.
///
/// Требование «ровно одна запись и весь ClientHello внутри неё» делает
/// преобразование идемпотентным: фрагменты уже разделённого пакета не
/// распознаются как новый ClientHello.
pub(crate) fn client_hello_record(packet: &PacketView<'_>) -> Option<ClientHelloRecord> {
    if !packet.is_tcp() {
        return None;
    }
    parse_client_hello(packet.tcp_payload()?)
}

/// Разбирает TLS-запись ClientHello из transport payload.
pub(crate) fn parse_client_hello(payload: &[u8]) -> Option<ClientHelloRecord> {
    let header = payload.get(..TLS_RECORD_HEADER_LEN)?;
    if header[0] != CONTENT_TYPE_HANDSHAKE {
        return None;
    }

    let version = u16::from_be_bytes([header[1], header[2]]);
    if !(TLS_VERSION_MIN..=TLS_VERSION_MAX).contains(&version) {
        return None;
    }

    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if record_len < 4 {
        return None;
    }

    let record_end = TLS_RECORD_HEADER_LEN.checked_add(record_len)?;
    if record_end != payload.len() {
        return None;
    }
    if payload[TLS_RECORD_HEADER_LEN] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }

    let handshake_len =
        (usize::from(payload[6]) << 16) | (usize::from(payload[7]) << 8) | usize::from(payload[8]);
    if handshake_len.checked_add(4)? != record_len {
        return None;
    }

    Some(ClientHelloRecord { record_len })
}

/// Применяет TLS record split или возвращает Direct.
pub(crate) fn apply(profile: &TlsRecordSplitProfile, packet: &PacketView<'_>) -> TransformPlan {
    let Some(record) = client_hello_record(packet) else {
        return TransformPlan::direct_view(packet);
    };
    let Some(tcp) = packet.tcp() else {
        return TransformPlan::direct_view(packet);
    };
    if plan::has_control_flags(tcp.header.flags) {
        return TransformPlan::direct_view(packet);
    }
    let Some(payload) = packet.tcp_payload() else {
        return TransformPlan::direct_view(packet);
    };

    if profile.split_at >= record.record_len {
        return TransformPlan::direct_view(packet);
    }

    let split_offset = TLS_RECORD_HEADER_LEN + profile.split_at;
    let (Some(first_payload), Some(second_payload)) =
        (payload.get(..split_offset), payload.get(split_offset..))
    else {
        return TransformPlan::direct_view(packet);
    };
    let Ok(seq_offset) = u32::try_from(split_offset) else {
        return TransformPlan::direct_view(packet);
    };

    let Some(first) = plan::rebuild_tcp(
        packet,
        tcp.header.seq,
        tcp.header.flags & !TCP_FLAG_PSH,
        first_payload,
        None,
    ) else {
        return TransformPlan::direct_view(packet);
    };
    let Some(second) = plan::rebuild_tcp(
        packet,
        tcp.header.seq.wrapping_add(seq_offset),
        tcp.header.flags,
        second_payload,
        None,
    ) else {
        return TransformPlan::direct_view(packet);
    };

    TransformPlan {
        original: PacketRecord::new(packet.bytes(), *packet.addr()),
        outputs: vec![
            plan::rewritten(first, *packet.addr()),
            plan::rewritten(second, *packet.addr()),
        ],
        fake_packets: Vec::new(),
        seq_delta: 0,
    }
}
