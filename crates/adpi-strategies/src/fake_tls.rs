//! Fake TLS: отправляет синтетический ClientHello как impostor-пакет.
//! Сами подделки в TCP-поток не попадают; при ненулевом `split_at` профиль
//! дополнительно фрагментирует настоящий ClientHello.

use adpi_model::DomainName;
use adpi_packet::{PacketView, TCP_FLAG_ACK, TCP_FLAG_PSH};

use crate::plan::{self, TransformPlan};
use crate::tls_record_split::client_hello_record;
use crate::ProfileError;

/// Проверенные параметры fake TLS.
///
/// SNI уже нормализован `DomainName`, TTL проверен конструктором. Профиль
/// заполняется из валидированного `StrategyConfig`, отдельного парсера нет.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeTlsProfile {
    sni: DomainName,
    ttl: u8,
    repeats: u8,
    seq_offset: u32,
    split_at: usize,
}

impl FakeTlsProfile {
    /// TTL синтетического пакета по умолчанию.
    ///
    /// Низкий TTL нужен, чтобы поддельный ClientHello не дошёл до сервера, но
    /// был виден промежуточному оборудованию.
    pub const DEFAULT_TTL: u8 = 3;

    /// Максимальный допустимый TTL поддельного пакета.
    ///
    /// Подделка лежит ниже текущего сегмента, поэтому поток она не портит при
    /// любом TTL. Но каждый экземпляр, дошедший до сервера, — старый дубль, и
    /// сервер отвечает на него ACK. Восьми хопов достаточно, чтобы подделку
    /// увидело промежуточное оборудование, и при этом она обычно не доходит
    /// до сервера.
    pub const MAX_TTL: u8 = 8;

    /// Сколько копий поддельного сегмента отправить.
    ///
    /// Одна копия теряется при перегрузке или фильтрации; промежуточное
    /// оборудование должно увидеть подделку до настоящего ClientHello.
    /// Каждая копия для получателя — старый дубль или сегмент вне окна, и он
    /// отвечает на неё ACK; серия одинаковых копий может вызвать лишний
    /// fast retransmit настоящего ClientHello. Это ожидаемая цена техники, а
    /// не свойство, которое отменяет split.
    pub const MAX_REPEATS: u8 = 8;

    /// Максимальный сдвиг назад от начала текущего сегмента.
    ///
    /// Подделка ставится целиком позади данных, ниже RCV.NXT получателя:
    /// он отбрасывает её как старый дубль и не буферизует, поэтому она не
    /// может стать данными потока даже после того, как клиент отправит больше
    /// байт. Так работает fooling «badseq».
    pub const MAX_SEQ_OFFSET: u32 = 65_535;

    /// Создаёт профиль с явным TTL.
    ///
    /// # Errors
    ///
    /// Возвращает `ProfileError::ZeroTtl` для нуля и
    /// `ProfileError::TtlTooLarge` выше `MAX_TTL`.
    pub fn new(sni: DomainName, ttl: u8) -> Result<Self, ProfileError> {
        Self::with_fooling(sni, ttl, 1, 0)
    }

    /// Создаёт профиль с повторами и сдвигом sequence.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку для нулевого или слишком большого TTL, нулевого или
    /// слишком большого числа повторов и сдвига sequence выше предела.
    pub fn with_fooling(
        sni: DomainName,
        ttl: u8,
        repeats: u8,
        seq_offset: u32,
    ) -> Result<Self, ProfileError> {
        Self::with_split(sni, ttl, repeats, seq_offset, 0)
    }

    /// Создаёт профиль с повторами, сдвигом sequence и разделением реального
    /// ClientHello (fake + split).
    ///
    /// `split_at` = 0 означает, что реальный сегмент уходит целиком.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку для недопустимых TTL, повторов, сдвига и смещения.
    pub fn with_split(
        sni: DomainName,
        ttl: u8,
        repeats: u8,
        seq_offset: u32,
        split_at: usize,
    ) -> Result<Self, ProfileError> {
        if ttl == 0 {
            return Err(ProfileError::ZeroTtl);
        }
        if ttl > Self::MAX_TTL {
            return Err(ProfileError::TtlTooLarge);
        }
        if repeats == 0 {
            return Err(ProfileError::ZeroRepeats);
        }
        if repeats > Self::MAX_REPEATS {
            return Err(ProfileError::RepeatsTooLarge);
        }
        if seq_offset > Self::MAX_SEQ_OFFSET {
            return Err(ProfileError::SeqOffsetTooLarge);
        }
        if split_at > crate::tls_record_split::TlsRecordSplitProfile::MAX_SPLIT_AT {
            return Err(ProfileError::SplitTooLarge);
        }
        Ok(Self {
            sni,
            ttl,
            repeats,
            seq_offset,
            split_at,
        })
    }

    /// Создаёт профиль с `DEFAULT_TTL`.
    #[must_use]
    pub fn with_default_ttl(sni: DomainName) -> Self {
        Self {
            sni,
            ttl: Self::DEFAULT_TTL,
            repeats: 1,
            seq_offset: 0,
            split_at: 0,
        }
    }

    /// Возвращает SNI поддельного ClientHello.
    #[must_use]
    pub const fn sni(&self) -> &DomainName {
        &self.sni
    }

    /// Возвращает TTL поддельного пакета.
    #[must_use]
    pub const fn ttl(&self) -> u8 {
        self.ttl
    }

    /// Возвращает число копий поддельного сегмента.
    #[must_use]
    pub const fn repeats(&self) -> u8 {
        self.repeats
    }

    /// Возвращает дополнительный сдвиг назад от начала сегмента.
    #[must_use]
    pub const fn seq_offset(&self) -> u32 {
        self.seq_offset
    }

    /// Возвращает смещение разделения реального ClientHello (0 — не делить).
    #[must_use]
    pub const fn split_at(&self) -> usize {
        self.split_at
    }
}

/// Применяет fake TLS или возвращает Direct.
pub(crate) fn apply(profile: &FakeTlsProfile, packet: &PacketView<'_>) -> TransformPlan {
    let Some(tcp) = packet.tcp() else {
        return TransformPlan::direct_view(packet);
    };
    if plan::has_control_flags(tcp.header.flags) {
        return TransformPlan::direct_view(packet);
    }
    if client_hello_record(packet).is_none() {
        return TransformPlan::direct_view(packet);
    }
    let random = client_random(packet);
    let Some(payload) = build_client_hello(profile.sni(), random) else {
        return TransformPlan::direct_view(packet);
    };
    // The fake ends below the current segment, so a compliant peer either sees
    // an old duplicate (end at or below RCV.NXT) or a segment far outside the
    // window; both are discarded and never buffered. On a fresh connection
    // those sequence numbers were never sent, so safety comes from that check,
    // not from an acknowledged range. Under u32 wrap the subtraction wraps,
    // but TCP serial arithmetic still orders the result behind RCV.NXT (the
    // distance stays far below 2^31 for seq_offset <= 65535), so the peer drops
    // it as an old duplicate. The on-path equipment still parses
    // the ClientHello. The guarantee covers the first ClientHello of a flow; a
    // later ClientHello sent while earlier data is still unacknowledged is not
    // covered by it. Placing the fake in front of the data (an in-window hole)
    // would be queued and could replace real bytes.
    let Ok(payload_len) = u32::try_from(payload.len()) else {
        return TransformPlan::direct_view(packet);
    };
    let behind = payload_len
        .wrapping_add(1)
        .wrapping_add(profile.seq_offset());
    let seq = tcp.header.seq.wrapping_sub(behind);
    let Some(bytes) = plan::rebuild_tcp(
        packet,
        seq,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        &payload,
        Some(profile.ttl()),
    ) else {
        return TransformPlan::direct_view(packet);
    };

    // fake,fakedsplit: the decoy is useful only when the real ClientHello is
    // also fragmented; some DPI reassembles the flow and would otherwise see
    // the blocked SNI unchanged.
    let mut plan = if profile.split_at() == 0 {
        TransformPlan::direct_view(packet)
    } else {
        match crate::tls_record_split::TlsRecordSplitProfile::new(profile.split_at()) {
            Ok(split) => crate::tls_record_split::apply(&split, packet),
            Err(_) => TransformPlan::direct_view(packet),
        }
    };
    for _ in 0..profile.repeats() {
        plan.fake_packets
            .push(plan::fake(bytes.clone(), packet.addr().with_impostor(true)));
    }
    plan
}

/// Выводит ClientHello random из байтов исходного пакета.
///
/// FNV-1a по захваченным байтам (адреса, порты, sequence, payload) задаёт seed
/// для xorshift-развёртки: разные соединения получают разный fake random, а
/// одинаковый вход всегда даёт одинаковый план. Константный шаблон позволил бы
/// связать все fake ClientHello с одним отпечатком.
fn client_random(packet: &PacketView<'_>) -> [u8; 32] {
    let mut state = 0xcbf2_9ce4_8422_2325_u64;
    for byte in packet.bytes() {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if state == 0 {
        state = 0x9e37_79b9_7f4a_7c15;
    }

    let mut random = [0_u8; 32];
    for chunk in random.chunks_exact_mut(8) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let value = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    random
}

/// Собирает минимальный корректный TLS ClientHello с указанным SNI.
fn build_client_hello(sni: &DomainName, random: [u8; 32]) -> Option<Vec<u8>> {
    let name = sni.as_str().as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    let server_name_list_len = 1_usize.checked_add(2)?.checked_add(name.len())?;
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&u16::try_from(2 + server_name_list_len).ok()?.to_be_bytes());
    extensions.extend_from_slice(&u16::try_from(server_name_list_len).ok()?.to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&u16::try_from(name.len()).ok()?.to_be_bytes());
    extensions.extend_from_slice(name);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(&u16::try_from(extensions.len()).ok()?.to_be_bytes());
    body.extend_from_slice(&extensions);

    let handshake_len = u32::try_from(body.len()).ok()?;
    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let record_len = u16::try_from(handshake.len()).ok()?;
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    Some(record)
}
