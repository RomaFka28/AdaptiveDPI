//! План вывода и низкоуровневая сборка сегментов.
//!
//! План всегда содержит исходный пакет и хотя бы один выходной пакет, поэтому
//! ошибка преобразования не может привести к drop: вызывающая сторона
//! отправляет первый output, который в fail-open случае побайтово равен
//! исходному пакету.

use adpi_model::{PacketAddr, PacketRecord};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, PacketView, IPV6_HEADER_LEN, TCP_FLAG_FIN, TCP_FLAG_PSH,
    TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN,
};

/// Роль выходного пакета в плане.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutPacketKind {
    /// Пакет не изменён и заменяет исходный на проводе.
    Original,
    /// Сегмент с пересобранным IPv4/TCP-заголовком и контрольными суммами.
    Rewritten,
    /// Синтетический пакет, который не является частью TCP-потока.
    Fake,
}

/// Один пакет, который нужно отправить после преобразования.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutPacket {
    /// Полные байты IPv4-пакета.
    pub bytes: Vec<u8>,
    /// Роль пакета в плане.
    pub kind: OutPacketKind,
    /// Метаданные захвата, с которыми пакет нужно отправить.
    pub address: PacketAddr,
    /// Требуется ли пометить пакет как impostor при отправке.
    pub impostor: bool,
}

/// Детерминированный результат применения одной стратегии.
///
/// `original` хранит пакет до преобразования. `outputs` содержит пакеты,
/// которые заменяют исходный на проводе; пустым он не бывает. `fake_packets`
/// содержит синтетические пакеты, которые отправляются отдельно и не меняют
/// TCP-поток. `seq_delta` — сдвиг sequence number для последующих пакетов
/// потока; MVP-стратегии его не меняют.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransformPlan {
    /// Исходный пакет с байтами и метаданными захвата.
    pub original: PacketRecord,
    /// Пакеты, заменяющие исходный; минимум один.
    pub outputs: Vec<OutPacket>,
    /// Синтетические пакеты для отдельной отправки.
    pub fake_packets: Vec<OutPacket>,
    /// Сдвиг sequence number для последующих пакетов потока.
    pub seq_delta: i64,
}

impl TransformPlan {
    /// Создаёт fail-open план, который отправляет исходные байты без изменений.
    #[must_use]
    pub fn direct(bytes: &[u8], addr: &PacketAddr) -> Self {
        Self {
            original: PacketRecord::new(bytes, *addr),
            outputs: vec![OutPacket {
                bytes: bytes.to_vec(),
                kind: OutPacketKind::Original,
                address: *addr,
                impostor: addr.impostor,
            }],
            fake_packets: Vec::new(),
            seq_delta: 0,
        }
    }

    /// Создаёт fail-open план из уже разобранного пакета.
    pub(crate) fn direct_view(packet: &PacketView<'_>) -> Self {
        Self::direct(packet.bytes(), packet.addr())
    }

    /// Возвращает true, когда план не меняет трафик.
    ///
    /// Такой план содержит ровно один исходный пакет и не содержит
    /// синтетических пакетов.
    #[must_use]
    pub fn is_fail_open(&self) -> bool {
        self.fake_packets.is_empty()
            && self.outputs.len() == 1
            && self.outputs[0].kind == OutPacketKind::Original
            && self.outputs[0].bytes.as_slice() == self.original.bytes()
    }
}

/// Создаёт пересобранный сегмент.
pub(crate) fn rewritten(bytes: Vec<u8>, address: PacketAddr) -> OutPacket {
    OutPacket {
        bytes,
        kind: OutPacketKind::Rewritten,
        address,
        impostor: address.impostor,
    }
}

/// Возвращает true, если у TCP-сегмента выставлен SYN, FIN или RST.
///
/// Такие сегменты управляют состоянием соединения; их нельзя делить, потому
/// что дополнительный сегмент изменил бы семантику handshake или закрытия.
pub(crate) fn has_control_flags(flags: u8) -> bool {
    flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST) != 0
}

/// Создаёт синтетический impostor-пакет.
pub(crate) fn fake(bytes: Vec<u8>, address: PacketAddr) -> OutPacket {
    OutPacket {
        bytes,
        kind: OutPacketKind::Fake,
        address,
        impostor: true,
    }
}

/// Необязательные изменения заголовка при пересборке fake-сегмента.
///
/// Все поля по умолчанию отсутствуют: `None` означает «скопировать исходный
/// байт без изменений». `options` заменяет всю область TCP-опций; длина должна
/// быть кратна четырём и не превышать 40 байт, иначе пересборка невозможна.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TcpOverrides<'a> {
    /// Новый TTL IPv4.
    pub(crate) ttl: Option<u8>,
    /// Испортить TCP-контрольную сумму собранного сегмента.
    ///
    /// Применяется только к подделкам: DPI принимает такой сегмент, а
    /// получатель молча отбрасывает его как битый, поэтому подделка не
    /// становится данными потока.
    pub(crate) badsum: bool,
    /// Обнулить IPv4 Identification в пересобранном сегменте.
    ///
    /// DPI может коррелировать подделку с настоящим потоком по IP ID;
    /// нулевой идентификатор разрывает эту связь и не влияет на доставку
    /// (фрагментация для таких сегментов не используется).
    pub(crate) ip_id_zero: bool,
    /// Новый ACK number; меняется только при выставленном ACK.
    pub(crate) ack: Option<u32>,
    /// Полная замена области TCP-опций.
    pub(crate) options: Option<&'a [u8]>,
}

/// Максимальное перекрытие sequence, которое принимают профили split.
pub(crate) const MAX_SEQOVL: usize = 1_024;

/// Строит реальный split по абсолютным границам TCP payload.
///
/// `boundaries` — строго возрастающие смещения от начала payload; каждое
/// оставляет непустые данные с обеих сторон. При `seqovl = 0` сегменты
/// непрерывны и идут в возрастающем порядке, поэтому результат побайтово
/// совпадает с прежним split. При `seqovl > 0` каждый сегмент после первого
/// начинается на `seqovl` байт раньше своей границы и повторяет те же байты
/// из предыдущего сегмента; sequence сдвигается на то же смещение. Если
/// перекрытие не помещается в payload или параметры некорректны, возвращается
/// None и вызывающая сторона обязана уйти в Direct.
///
/// PSH остаётся только на последнем логическом сегменте (том, который
/// заканчивает payload), независимо от порядка отправки. При `disorder`
/// выходные пакеты разворачиваются: последний сегмент уходит первым.
#[allow(dead_code)]
pub(crate) fn split_plan(
    packet: &PacketView<'_>,
    payload: &[u8],
    seq: u32,
    flags: u8,
    boundaries: &[usize],
    disorder: bool,
    seqovl: usize,
) -> Option<TransformPlan> {
    split_plan_with_pattern(
        packet,
        payload,
        seq,
        flags,
        boundaries,
        disorder,
        seqovl,
        crate::seqovl_pattern::SeqOvlPattern::Real,
    )
}

/// Builds a split plan with an optional built-in `seqovl_pattern`.
///
/// When `pattern == SeqOvlPattern::Real`, behavior is byte-identical to
/// [`split_plan`]. When `pattern != SeqOvlPattern::Real && seqovl > 0`,
/// `pattern.fill(seqovl)` is prepended before segment 0 at
/// `seq.wrapping_sub(seqovl)`, strictly below `RCV.NXT = seq`, so RFC 9293
/// receivers trim the decoy prefix while segments `1..N` carry exact
/// contiguous real slices `[b_{i-1}..b_i]` at `seq.wrapping_add(b_{i-1})`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn split_plan_with_pattern(
    packet: &PacketView<'_>,
    payload: &[u8],
    seq: u32,
    flags: u8,
    boundaries: &[usize],
    disorder: bool,
    seqovl: usize,
    pattern: crate::seqovl_pattern::SeqOvlPattern,
) -> Option<TransformPlan> {
    if boundaries.is_empty() || seqovl > MAX_SEQOVL {
        return None;
    }
    let mut previous = 0_usize;
    for boundary in boundaries {
        if *boundary <= previous || *boundary >= payload.len() {
            return None;
        }
        previous = *boundary;
    }

    let use_pattern = pattern != crate::seqovl_pattern::SeqOvlPattern::Real;
    if use_pattern && seqovl == 0 {
        return None;
    }
    if !use_pattern && seqovl > 0 && boundaries[0] < seqovl {
        return None;
    }

    let segment_count = boundaries.len() + 1;
    let mut outputs = Vec::with_capacity(segment_count);
    for index in 0..segment_count {
        let segment_flags = if index + 1 == segment_count {
            flags
        } else {
            flags & !TCP_FLAG_PSH
        };
        let bytes = if use_pattern && index == 0 {
            let end = boundaries[0];
            let real_head = payload.get(0..end)?;
            let mut seg0 = pattern.fill(seqovl);
            seg0.extend_from_slice(real_head);
            let back = u32::try_from(seqovl).ok()?;
            rebuild_tcp(packet, seq.wrapping_sub(back), segment_flags, &seg0, None)?
        } else {
            let start = if index == 0 {
                0
            } else if use_pattern {
                boundaries[index - 1]
            } else {
                boundaries[index - 1].checked_sub(seqovl)?
            };
            let end = boundaries.get(index).copied().unwrap_or(payload.len());
            let segment = payload.get(start..end)?;
            let seq_offset = u32::try_from(start).ok()?;
            rebuild_tcp(
                packet,
                seq.wrapping_add(seq_offset),
                segment_flags,
                segment,
                None,
            )?
        };
        outputs.push(rewritten(bytes, *packet.addr()));
    }
    if disorder {
        outputs.reverse();
    }

    Some(TransformPlan {
        original: PacketRecord::new(packet.bytes(), *packet.addr()),
        outputs,
        fake_packets: Vec::new(),
        seq_delta: 0,
    })
}

/// Пересобирает IPv4/TCP-пакет с новыми sequence, flags, payload и TTL.
///
/// Копирует исходные IP- и TCP-заголовки, включая опции, меняет только
/// перечисленные поля и пересчитывает контрольные суммы. Возвращает None,
/// если пакет нельзя безопасно пересобрать; вызывающий код обязан перейти в
/// fail-open.
pub(crate) fn rebuild_tcp(
    packet: &PacketView<'_>,
    seq: u32,
    flags: u8,
    payload: &[u8],
    ttl: Option<u8>,
) -> Option<Vec<u8>> {
    rebuild_tcp_with(
        packet,
        seq,
        flags,
        payload,
        TcpOverrides {
            ttl,
            ..TcpOverrides::default()
        },
    )
}

/// Пересобирает IPv4/TCP-пакет с дополнительными заменами заголовка.
///
/// Любая замена заголовка применяется до вычисления контрольных сумм, поэтому
/// они всегда покрывают финальные байты. `badsum` — единственное исключение:
/// он намеренно портит TCP-сумму после расчёта. Опции копируются как единый блок: при
/// `options = Some` берётся только 20-байтовый TCP-заголовок, затем новая
/// область опций и пересчитанный data offset.
pub(crate) fn rebuild_tcp_with(
    packet: &PacketView<'_>,
    seq: u32,
    flags: u8,
    payload: &[u8],
    overrides: TcpOverrides<'_>,
) -> Option<Vec<u8>> {
    let tcp = packet.tcp()?;
    let is_ipv6 = packet.is_ipv6();
    let ip_header_len = packet.ip_header_len();
    let tcp_header_len = match overrides.options {
        Some(options) => {
            if options.len() > 40 || !options.len().is_multiple_of(4) {
                return None;
            }
            TCP_MIN_HEADER_LEN.checked_add(options.len())?
        }
        None => usize::from(tcp.header.header_len),
    };
    let total_len = ip_header_len
        .checked_add(tcp_header_len)?
        .checked_add(payload.len())?;
    let ip_len_field = if is_ipv6 {
        u16::try_from(total_len.checked_sub(IPV6_HEADER_LEN)?).ok()?
    } else {
        u16::try_from(total_len).ok()?
    };
    let bytes = packet.bytes();
    let tcp_start = ip_header_len;
    let tcp_end = tcp_start.checked_add(usize::from(tcp.header.header_len))?;

    let mut rebuilt = Vec::with_capacity(total_len);
    rebuilt.extend_from_slice(bytes.get(..ip_header_len)?);
    if is_ipv6 {
        rebuilt[4..6].copy_from_slice(&ip_len_field.to_be_bytes());
        if let Some(ttl) = overrides.ttl {
            rebuilt[7] = ttl;
        }
    } else {
        rebuilt[2..4].copy_from_slice(&ip_len_field.to_be_bytes());
        if let Some(ttl) = overrides.ttl {
            rebuilt[8] = ttl;
        }
        if overrides.ip_id_zero {
            rebuilt[4..6].copy_from_slice(&[0, 0]);
        }
    }
    rebuilt.extend_from_slice(bytes.get(tcp_start..tcp_end)?);
    if let Some(options) = overrides.options {
        rebuilt.truncate(tcp_start.checked_add(TCP_MIN_HEADER_LEN)?);
        rebuilt.extend_from_slice(options);
        let data_offset = u8::try_from(tcp_header_len / 4).ok()?;
        rebuilt[tcp_start + 12] = data_offset << 4;
    }
    rebuilt[tcp_start + 4..tcp_start + 8].copy_from_slice(&seq.to_be_bytes());
    if let Some(ack) = overrides.ack {
        rebuilt[tcp_start + 8..tcp_start + 12].copy_from_slice(&ack.to_be_bytes());
    }
    rebuilt[tcp_start + 13] = flags;
    rebuilt[tcp_start + 16..tcp_start + 18].copy_from_slice(&[0, 0]);
    rebuilt.extend_from_slice(payload);

    if !is_ipv6 {
        fix_ipv4_checksum(&mut rebuilt).ok()?;
    }
    fix_tcp_checksum(&mut rebuilt).ok()?;
    if overrides.badsum {
        corrupt_tcp_checksum(&mut rebuilt, ip_header_len)?;
    }
    Some(rebuilt)
}

/// Портит TCP-контрольную сумму собранного IPv4/TCP-пакета.
///
/// IPv4-заголовок остаётся верным, чтобы пакет был маршрутизирован; меняется
/// только TCP-сумма. Ненулевое неверное значение никогда не выглядит как
/// «сумма не вычислена». Помощник общий для пересборки с `badsum` и для
/// дробления сохранённой подделки по MSS.
pub(crate) fn corrupt_tcp_checksum(bytes: &mut [u8], ip_header_len: usize) -> Option<()> {
    let offset = ip_header_len.checked_add(16)?;
    *bytes.get_mut(offset)? ^= 0xff;
    Some(())
}
