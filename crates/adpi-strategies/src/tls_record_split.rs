//! TLS record split: делит ClientHello на TCP-сегменты внутри первой
//! TLS-записи по числовому смещению или по семантическим точкам.

use adpi_packet::{client_hello_info, PacketView};

use crate::plan::{self, TransformPlan};
use crate::seqovl_pattern::SeqOvlPattern;
use crate::split_position::{resolve_positions, TlsSplitPosition};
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
/// Поле закрыто: значение можно получить только через конструкторы, поэтому
/// некорректный параметр не попадает в преобразование. Интегратор заполняет
/// профиль из уже провалидированного `StrategyConfig`.
///
/// Профиль задаёт ровно один способ разделения:
/// - числовой `split_at` отсчитывается от payload TLS-записи, то есть после её
///   пятибайтового заголовка; граница TCP-сегмента равна `5 + split_at`;
/// - список семантических `positions` даёт абсолютные смещения от начала TCP
///   payload. Несколько позиций создают N+1 сегмент.
///
/// Числовое значение проверяется только на верхнюю границу профиля: если оно
/// не меньше длины фактической записи, преобразование не применяется и план
/// остаётся Direct (offset inert). Семантическая позиция, которая не оставляет
/// данных по обе стороны, тоже переводит весь план в Direct.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsRecordSplitProfile {
    split_at: usize,
    positions: Vec<TlsSplitPosition>,
    disorder: bool,
    seqovl: usize,
    seqovl_pattern: SeqOvlPattern,
    randomize: bool,
}

impl TlsRecordSplitProfile {
    /// Максимальное смещение внутри TLS-записи.
    pub const MAX_SPLIT_AT: usize = 16_384;

    /// Максимальное число семантических позиций в одном профиле.
    pub const MAX_SPLIT_POSITIONS: usize = 8;

    /// Максимальное перекрытие sequence между соседними сегментами.
    pub const MAX_SEQOVL: usize = crate::plan::MAX_SEQOVL;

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
        Ok(Self {
            split_at,
            positions: Vec::new(),
            disorder: false,
            seqovl: 0,
            seqovl_pattern: SeqOvlPattern::Real,
            randomize: false,
        })
    }

    /// Создаёт профиль из семантических позиций.
    ///
    /// Позиции сортируются по имени и дедуплицируются: конфигурация уже
    /// отвергает повторы, но профиль не должен зависеть от её проверок.
    ///
    /// # Errors
    ///
    /// Возвращает `ProfileError::SplitPositionsEmpty` для пустого списка и
    /// `ProfileError::SplitPositionsTooMany` выше `MAX_SPLIT_POSITIONS`.
    pub fn with_positions(mut positions: Vec<TlsSplitPosition>) -> Result<Self, ProfileError> {
        if positions.is_empty() {
            return Err(ProfileError::SplitPositionsEmpty);
        }
        if positions.len() > Self::MAX_SPLIT_POSITIONS {
            return Err(ProfileError::SplitPositionsTooMany);
        }
        positions.sort_by_key(|position| position.name());
        positions.dedup();
        Ok(Self {
            split_at: 0,
            positions,
            disorder: false,
            seqovl: 0,
            seqovl_pattern: SeqOvlPattern::Real,
            randomize: false,
        })
    }

    /// Возвращает смещение от начала payload TLS-записи (после record header).
    ///
    /// Смещение может быть больше длины конкретного ClientHello; тогда
    /// стратегия возвращает Direct и offset не влияет на трафик. Для профиля
    /// с семантическими позициями возвращает 0.
    #[must_use]
    pub const fn split_at(&self) -> usize {
        self.split_at
    }

    /// Возвращает семантические позиции; пустой список означает числовой
    /// `split_at`.
    #[must_use]
    pub fn positions(&self) -> &[TlsSplitPosition] {
        &self.positions
    }

    /// Возвращает true, когда сегменты уходят в обратном порядке.
    #[must_use]
    pub const fn disorder(&self) -> bool {
        self.disorder
    }

    /// Возвращает true, когда граница `sni` выбирается внутри имени.
    #[must_use]
    pub const fn randomize(&self) -> bool {
        self.randomize
    }

    /// Включает opt-in рандомизацию позиции `sni`.
    ///
    /// Точка выбирается детерминированно по байтам ClientHello между началом
    /// имени и серединой second-level метки. Для односимвольной SLD диапазон
    /// пуст и остаётся штатная граница `sni`.
    ///
    /// # Errors
    ///
    /// Возвращает `ProfileError::RandomizeWithoutSni`, если в профиле нет
    /// семантической позиции `sni` (числовой split или только midsld/endhost).
    pub fn with_randomize(mut self, enabled: bool) -> Result<Self, ProfileError> {
        if enabled && !self.positions.contains(&TlsSplitPosition::SNI) {
            return Err(ProfileError::RandomizeWithoutSni);
        }
        self.randomize = enabled;
        Ok(self)
    }

    /// Возвращает абсолютные границы разделения полного payload.
    ///
    /// Смещения отсчитываются от начала TCP payload, то есть включают
    /// пятибайтовый TLS record header. Пустой результат или None означает, что
    /// профиль не оставляет данных по обе стороны или payload не является
    /// целой записью ClientHello. Метод нужен пересборке segmented ClientHello:
    /// она применяет тот же профиль к собранному сообщению, а не к одному
    /// сегменту.
    #[must_use]
    pub fn boundaries(&self, payload: &[u8]) -> Option<Vec<usize>> {
        let record = parse_client_hello(payload)?;
        if self.positions.is_empty() {
            if self.split_at >= record.record_len {
                return None;
            }
            let offset = TLS_RECORD_HEADER_LEN.checked_add(self.split_at)?;
            return (offset > 0 && offset < payload.len()).then_some(vec![offset]);
        }
        let info = client_hello_info(payload).ok()?;
        resolve_positions(payload, &info, &self.positions, self.randomize)
    }

    /// Возвращает перекрытие sequence между соседними сегментами.
    ///
    /// Ноль означает непрерывные сегменты.
    #[must_use]
    pub const fn seqovl(&self) -> usize {
        self.seqovl
    }

    /// Возвращает шаблон заполнения для `seqovl`.
    #[must_use]
    pub const fn seqovl_pattern(&self) -> SeqOvlPattern {
        self.seqovl_pattern
    }

    /// Задаёт встроенный шаблон заполнения для `seqovl`.
    ///
    /// # Errors
    ///
    /// Возвращает `ProfileError::SeqOvlPatternWithoutSeqOvl`, если задан
    /// шаблон, отличный от [`SeqOvlPattern::Real`], при `seqovl == 0`.
    pub fn with_seqovl_pattern(mut self, pattern: SeqOvlPattern) -> Result<Self, ProfileError> {
        if pattern != SeqOvlPattern::Real && self.seqovl == 0 {
            return Err(ProfileError::SeqOvlPatternWithoutSeqOvl);
        }
        self.seqovl_pattern = pattern;
        Ok(self)
    }

    /// Включает обратный порядок отправки и/или перекрытие sequence.
    ///
    /// # Errors
    ///
    /// Возвращает `ProfileError::SeqOvlTooLarge` выше `MAX_SEQOVL` и
    /// `ProfileError::SeqOvlWithoutSplit`, если перекрытие задано без
    /// реального split.
    pub fn with_desync(mut self, disorder: bool, seqovl: usize) -> Result<Self, ProfileError> {
        if seqovl > Self::MAX_SEQOVL {
            return Err(ProfileError::SeqOvlTooLarge);
        }
        if seqovl > 0 && self.split_at == 0 && self.positions.is_empty() {
            return Err(ProfileError::SeqOvlWithoutSplit);
        }
        self.disorder = disorder;
        self.seqovl = seqovl;
        Ok(self)
    }
}

/// Разобранная первая TLS-запись ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClientHelloRecord {
    /// Длина payload TLS-записи без пятибайтового заголовка.
    pub(crate) record_len: usize,
}

/// Возвращает первую TLS-запись, если пакет начинается с полного
/// ClientHello.
///
/// За первой записью могут идти другие (early data, следующее сообщение);
/// они не входят в ClientHello и остаются хвостом. Идемпотентность держится
/// на полноте записи: первый фрагмент уже разделённого пакета объявляет
/// большую длину, чем у него есть, и распознаётся как усечённый, а остальные
/// фрагменты начинаются не с заголовка записи.
pub(crate) fn client_hello_record(packet: &PacketView<'_>) -> Option<ClientHelloRecord> {
    if !packet.is_tcp() {
        return None;
    }
    parse_client_hello(packet.tcp_payload()?)
}

/// Разбирает TLS-запись ClientHello из transport payload.
///
/// Первая запись должна быть полной, но за ней могут идти другие записи —
/// early data (0x17) или следующее handshake-сообщение. Они не входят в
/// ClientHello: `record_len` всегда указывает на первую запись, а байты после
/// неё остаются неизменным хвостом. Усечённая запись по-прежнему отвергается.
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
    if record_end > payload.len() {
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

    if profile.positions().is_empty() {
        apply_numeric(
            profile,
            packet,
            payload,
            tcp.header.seq,
            tcp.header.flags,
            record,
        )
    } else {
        apply_positions(profile, packet, payload, tcp.header.seq, tcp.header.flags)
    }
}

/// Числовой путь при выключенных `disorder`/`seqovl` сохраняет поведение
/// прежних версий побайтово.
fn apply_numeric(
    profile: &TlsRecordSplitProfile,
    packet: &PacketView<'_>,
    payload: &[u8],
    seq: u32,
    flags: u8,
    record: ClientHelloRecord,
) -> TransformPlan {
    if profile.split_at >= record.record_len {
        return TransformPlan::direct_view(packet);
    }

    let split_offset = TLS_RECORD_HEADER_LEN + profile.split_at;
    plan::split_plan_with_pattern(
        packet,
        payload,
        seq,
        flags,
        &[split_offset],
        profile.disorder(),
        profile.seqovl(),
        profile.seqovl_pattern(),
    )
    .unwrap_or_else(|| TransformPlan::direct_view(packet))
}

/// Семантический путь: все позиции разрешаются в абсолютные смещения, затем
/// payload режется в возрастающем порядке. Порядок отправки и перекрытие
/// sequence задаёт профиль. Любая инертная позиция делает план Direct, чтобы
/// набор сегментов не изменился молча.
fn apply_positions(
    profile: &TlsRecordSplitProfile,
    packet: &PacketView<'_>,
    payload: &[u8],
    seq: u32,
    flags: u8,
) -> TransformPlan {
    let Some(splits) = profile.boundaries(payload) else {
        return TransformPlan::direct_view(packet);
    };

    plan::split_plan_with_pattern(
        packet,
        payload,
        seq,
        flags,
        &splits,
        profile.disorder(),
        profile.seqovl(),
        profile.seqovl_pattern(),
    )
    .unwrap_or_else(|| TransformPlan::direct_view(packet))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Собирает минимальную TLS-запись ClientHello с телом из нулей.
    fn client_hello_record(body_len: usize) -> Vec<u8> {
        let record_len = 4 + body_len;
        let mut payload = vec![0x16, 0x03, 0x01];
        payload.extend_from_slice(
            &u16::try_from(record_len)
                .expect("record fits")
                .to_be_bytes(),
        );
        payload.push(HANDSHAKE_CLIENT_HELLO);
        let handshake_len = u32::try_from(body_len).expect("handshake fits");
        payload.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
        payload.resize(TLS_RECORD_HEADER_LEN + record_len, 0);
        payload
    }

    #[test]
    fn trailing_record_is_not_part_of_the_client_hello() {
        let hello = client_hello_record(16);
        let record_len = hello.len() - TLS_RECORD_HEADER_LEN;
        assert_eq!(
            parse_client_hello(&hello).expect("exact record"),
            ClientHelloRecord { record_len }
        );

        // 0x17 (application data) record сразу после ClientHello: early data.
        let mut payload = hello;
        payload.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
        let record = parse_client_hello(&payload).expect("trailing record is accepted");
        assert_eq!(
            record.record_len, record_len,
            "record_len points at the first record only"
        );
        assert!(
            TLS_RECORD_HEADER_LEN + record.record_len < payload.len(),
            "the trailing record stays outside the ClientHello"
        );
    }

    #[test]
    fn truncated_record_is_still_rejected() {
        let hello = client_hello_record(16);
        assert!(parse_client_hello(&hello[..hello.len() - 1]).is_none());
        assert!(parse_client_hello(&hello[..TLS_RECORD_HEADER_LEN + 4]).is_none());
    }
}
