//! Перевод между `WINDIVERT_ADDRESS` и доменным `PacketAddr`.
//!
//! Ядро не знает о WinDivert, поэтому адаптер переводит метаданные захвата в
//! обе стороны. Байты пакета не меняются: адрес описывает только направление,
//! путь (loopback/impostor) и индексы интерфейса.

use adpi_model::{PacketAddr, PacketDirection};

use crate::binding::{address_flag, Address};
use crate::checksum::ChecksumState;

/// Читает метаданные захвата из адреса WinDivert.
///
/// # Unsafe
///
/// Чтение поля union требует `unsafe` даже при инициализированном варианте.
/// Для handle слоя `WINDIVERT_LAYER_NETWORK` драйвер всегда заполняет
/// `DataNetwork`, поэтому читается именно этот вариант.
#[must_use]
pub fn to_packet_addr(addr: &Address) -> PacketAddr {
    // SAFETY: адаптер открывает handle на слое NETWORK, и WinDivert для этого
    // слоя инициализирует поле union `Network`; остальные варианты не читаются.
    let network = unsafe { addr.body.network };

    PacketAddr::new(if addr.outbound() {
        PacketDirection::Outbound
    } else {
        PacketDirection::Inbound
    })
    .with_loopback(addr.loopback())
    .with_impostor(addr.impostor())
    .with_if_idx(network.if_idx)
    .with_sub_if_idx(network.sub_if_idx)
    .with_timestamp(addr.timestamp)
    .with_ipv6(addr.is_ipv6())
    .with_ip_checksum(addr.ip_checksum())
    .with_tcp_checksum(addr.tcp_checksum())
    .with_udp_checksum(addr.udp_checksum())
}

/// Собирает адрес WinDivert для отправки пакета.
///
/// Направление, loopback и impostor восстанавливаются из метаданных захвата,
/// чтобы reinject шёл по тому же пути, по которому пакет был перехвачен.
/// Флаги контрольных сумм берутся из проверки отправляемых байтов, а не из
/// исходного адреса. Выставленный флаг обещает, что байты суммы уже верны и
/// WinDivert оставит их как есть; снятый — что драйвер пересчитает эту сумму
/// при отправке. Адаптер сам `WinDivertHelperCalcChecksums` не вызывает, а
/// стратегия, меняющая байты и оставляющая флаг выставленным, обязана
/// пересчитать сумму сама (см. `checksum`).
#[must_use]
pub fn from_packet_addr(addr: &PacketAddr, checksums: ChecksumState) -> Address {
    let mut flags = 0;
    if addr.direction == PacketDirection::Outbound {
        flags |= address_flag::OUTBOUND;
    }
    if addr.loopback {
        flags |= address_flag::LOOPBACK;
    }
    if addr.impostor {
        flags |= address_flag::IMPOSTOR;
    }
    if addr.ipv6 {
        flags |= address_flag::IPV6;
    }
    if checksums.ip {
        flags |= address_flag::IP_CHECKSUM;
    }
    if checksums.tcp {
        flags |= address_flag::TCP_CHECKSUM;
    }

    Address::for_send(addr.timestamp, flags, addr.if_idx, addr.sub_if_idx)
}
