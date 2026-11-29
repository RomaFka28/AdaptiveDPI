//! TCP split: делит payload TLS ClientHello или HTTP request head на два
//! TCP-сегмента по заданному смещению.

use adpi_model::PacketRecord;
use adpi_packet::{PacketView, TCP_FLAG_PSH};

use crate::plan::{self, TransformPlan};
use crate::tls_record_split::parse_client_hello;
use crate::ProfileError;

/// Проверенные параметры TCP split.
///
/// Поле закрыто: значение можно получить только через `new`. Профиль
/// заполняется из валидированного `StrategyConfig`, отдельного парсера здесь
/// нет.
///
/// `split_at` отсчитывается от начала TCP payload, а не от TLS record header
/// и не от IP-пакета. Значение проверяется только на верхнюю границу профиля:
/// если оно не меньше фактической длины payload, преобразование не применяется
/// и план остаётся Direct (offset inert).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSplitProfile {
    split_at: usize,
}

impl TcpSplitProfile {
    /// Максимальное смещение внутри TCP payload.
    pub const MAX_SPLIT_AT: usize = 65_495;

    /// Создаёт профиль со смещением `split_at` от начала TCP payload.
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

    /// Возвращает смещение от начала TCP payload.
    ///
    /// Смещение может быть больше длины конкретного ClientHello или HTTP
    /// request head; тогда стратегия возвращает Direct и offset не влияет на
    /// трафик.
    #[must_use]
    pub const fn split_at(&self) -> usize {
        self.split_at
    }
}

/// Применяет TCP split или возвращает Direct.
pub(crate) fn apply(profile: &TcpSplitProfile, packet: &PacketView<'_>) -> TransformPlan {
    let Some(tcp) = packet.tcp() else {
        return TransformPlan::direct_view(packet);
    };
    if plan::has_control_flags(tcp.header.flags) {
        return TransformPlan::direct_view(packet);
    }
    let Some(payload) = packet.tcp_payload() else {
        return TransformPlan::direct_view(packet);
    };
    if !can_split(payload, profile.split_at) {
        return TransformPlan::direct_view(packet);
    }

    let (Some(first_payload), Some(second_payload)) = (
        payload.get(..profile.split_at),
        payload.get(profile.split_at..),
    ) else {
        return TransformPlan::direct_view(packet);
    };
    let Ok(seq_offset) = u32::try_from(profile.split_at) else {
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

/// Проверяет, что пакет содержит полный TLS ClientHello или полный HTTP
/// request head и что смещение оставляет данные по обе стороны.
///
/// Разделение только полного заголовка делает преобразование идемпотентным:
/// первый фрагмент нельзя распознать как новый заголовок, а второй начинается
/// с середины.
fn can_split(payload: &[u8], split_at: usize) -> bool {
    if split_at == 0 || split_at >= payload.len() {
        return false;
    }
    if parse_client_hello(payload).is_some() {
        return true;
    }
    http_request_head_len(payload).is_some_and(|header_len| split_at < header_len)
}

/// Возвращает длину HTTP request head вместе с завершающей пустой строкой.
fn http_request_head_len(payload: &[u8]) -> Option<usize> {
    let line_end = payload.windows(2).position(|window| window == b"\r\n")?;
    let request_line = payload.get(..line_end)?;
    if !(request_line.ends_with(b" HTTP/1.1") || request_line.ends_with(b" HTTP/1.0")) {
        return None;
    }
    const METHODS: [&[u8]; 9] = [
        b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"CONNECT", b"TRACE", b"PATCH",
    ];
    let method = request_line.split(|byte| *byte == b' ').next()?;
    if !METHODS.contains(&method) {
        return None;
    }
    let header_end = payload
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    header_end.checked_add(4)
}
