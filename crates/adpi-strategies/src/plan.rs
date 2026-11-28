//! План вывода и низкоуровневая сборка сегментов.
//!
//! План всегда содержит исходный пакет и хотя бы один выходной пакет, поэтому
//! ошибка преобразования не может привести к drop: вызывающая сторона
//! отправляет первый output, который в fail-open случае побайтово равен
//! исходному пакету.

use adpi_model::{PacketAddr, PacketRecord};
use adpi_packet::{
    fix_ipv4_checksum, fix_tcp_checksum, PacketView, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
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
            && self.outputs[0].bytes == self.original.bytes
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
    let tcp = packet.tcp()?;
    let ip_header_len = usize::from(packet.ipv4().header_len);
    let tcp_header_len = usize::from(tcp.header.header_len);
    let total_len = u16::try_from(ip_header_len + tcp_header_len + payload.len()).ok()?;
    let bytes = packet.bytes();
    let tcp_start = ip_header_len;
    let tcp_end = tcp_start.checked_add(tcp_header_len)?;

    let mut rebuilt = Vec::with_capacity(usize::from(total_len));
    rebuilt.extend_from_slice(bytes.get(..ip_header_len)?);
    rebuilt[2..4].copy_from_slice(&total_len.to_be_bytes());
    if let Some(ttl) = ttl {
        rebuilt[8] = ttl;
    }
    rebuilt.extend_from_slice(bytes.get(tcp_start..tcp_end)?);
    rebuilt[tcp_start + 4..tcp_start + 8].copy_from_slice(&seq.to_be_bytes());
    rebuilt[tcp_start + 13] = flags;
    rebuilt[tcp_start + 16..tcp_start + 18].copy_from_slice(&[0, 0]);
    rebuilt.extend_from_slice(payload);

    fix_ipv4_checksum(&mut rebuilt).ok()?;
    fix_tcp_checksum(&mut rebuilt).ok()?;
    Some(rebuilt)
}
