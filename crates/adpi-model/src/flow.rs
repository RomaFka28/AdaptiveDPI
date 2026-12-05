//! Five-tuple identity of a transport flow.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Transport protocol tracked by the MVP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Transmission Control Protocol. The only protocol the MVP may mutate.
    Tcp,
    /// User Datagram Protocol. Parsed for identification; the opt-in QUIC
    /// branch may add fakes or send IPv4 fragments instead of the original.
    Udp,
}

/// Идентификатор одного направления транспортного потока.
///
/// Модель хранит адреса как IpAddr; IPv4-only фильтр MVP проверяет packet слой.
/// Равенство и хеширование структурные по всем полям, поэтому обратный ключ
/// не равен исходному.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FlowKey {
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Source TCP or UDP port.
    pub src_port: u16,
    /// Destination TCP or UDP port.
    pub dst_port: u16,
    /// Transport protocol.
    pub protocol: Protocol,
}

impl FlowKey {
    /// Creates a flow key from its five components.
    #[must_use]
    pub const fn new(
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        protocol: Protocol,
    ) -> Self {
        Self {
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol,
        }
    }

    /// Возвращает отдельный ключ встречного направления.
    ///
    /// Используйте его явно для ответного трафика; автоматической канонизации
    /// или объединения двух направлений здесь нет.
    #[must_use]
    pub const fn reversed(self) -> Self {
        Self {
            src_ip: self.dst_ip,
            dst_ip: self.src_ip,
            src_port: self.dst_port,
            dst_port: self.src_port,
            protocol: self.protocol,
        }
    }
}
