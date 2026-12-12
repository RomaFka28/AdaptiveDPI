//! Детерминированные синтетические фикстуры для replay-тестов.
//!
//! Пакеты собираются в памяти из диапазонов документации RFC 5737 и RFC 3849;
//! сеть, pcap-файлы и пользовательский трафик не используются. Генератор не
//! бросает кубик: одинаковый вызов всегда даёт одинаковые байты, поэтому отчёт
//! replay-прогона воспроизводим.
//!
//! HTTP-запрос несёт настоящий заголовок Host, а TLS-запись - структурно
//! корректный ClientHello с расширением server_name. Разбор этих фикстур
//! выполняют production-парсеры `adpi_packet` (Task 5); генератор отвечает
//! только за корректность байтов и воспроизводимость.

use std::sync::Arc;

use adpi_model::{PacketAddr, PacketRecord};

/// Клиентский адрес из TEST-NET-1.
pub const CLIENT_IP: [u8; 4] = [192, 0, 2, 10];
/// Адрес сервера из TEST-NET-2.
pub const SERVER_IP: [u8; 4] = [198, 51, 100, 20];
/// Исходный порт клиента.
pub const CLIENT_PORT: u16 = 51_515;
/// Порт HTTP из MVP-набора.
pub const HTTP_PORT: u16 = 80;
/// Порт HTTPS из MVP-набора.
pub const HTTPS_PORT: u16 = 443;
/// Домен, который тестовый pipeline считает разрешённым.
pub const ALLOWED_HOST: &str = "example.com";
/// Домен, которого нет в конфигурации: трафик должен уйти напрямую.
pub const UNKNOWN_HOST: &str = "unlisted.example.net";

/// TCP PSH|ACK.
const TCP_PSH_ACK: u8 = 0x18;

/// Клиентский IPv6-адрес из документационного диапазона 2001:db8::/32.
const CLIENT_IPV6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10];
/// Серверный IPv6-адрес из документационного диапазона 2001:db8::/32.
const SERVER_IPV6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20];

/// Считает контрольную сумму RFC 1071 по частям.
///
/// Отдельная реализация нужна, чтобы фикстуры не зависели от кода разбора:
/// пакет собирается независимо от adpi-packet.
fn checksum16(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for chunk in chunks {
        let mut pairs = chunk.chunks_exact(2);
        for pair in pairs.by_ref() {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let [tail] = pairs.remainder() {
            sum += u32::from(*tail) << 8;
        }
    }
    while sum > u32::from(u16::MAX) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Собирает IPv4/TCP пакет с корректными контрольными суммами.
pub fn tcp_packet(port: u16, seq: u32, flags: u8, payload: &[u8]) -> PacketRecord {
    let total_len = 20 + 20 + payload.len();
    let mut packet = vec![0u8; total_len];

    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&CLIENT_IP);
    packet[16..20].copy_from_slice(&SERVER_IP);
    let ip_checksum = checksum16(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    packet[20..22].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    packet[22..24].copy_from_slice(&port.to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = flags;
    packet[34..36].copy_from_slice(&0xffffu16.to_be_bytes());
    packet[40..].copy_from_slice(payload);

    let mut pseudo_header = Vec::with_capacity(12);
    pseudo_header.extend_from_slice(&CLIENT_IP);
    pseudo_header.extend_from_slice(&SERVER_IP);
    pseudo_header.push(0);
    pseudo_header.push(6);
    pseudo_header.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    let tcp_checksum = checksum16(&[&pseudo_header, &packet[20..]]);
    packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());

    PacketRecord::new(packet, PacketAddr::outbound())
}

/// Payload обычного HTTP GET с заголовком Host.
pub fn http_request_payload(host: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
}

/// Payload структурно корректного TLS ClientHello с расширением server_name.
///
/// Длины record, handshake и расширений вычисляются из host, поэтому запись
/// остаётся согласованной при любом домене из фикстур.
pub fn tls_client_hello_payload(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let name_len = u16::try_from(name.len()).expect("host fits in a TLS name length");
    let extension_len = 2 + 1 + 2 + name_len;
    let list_len = 1 + 2 + name_len;

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&extension_len.to_be_bytes());
    extensions.extend_from_slice(&list_len.to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&name_len.to_be_bytes());
    extensions.extend_from_slice(name);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("extensions fit in u16")
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    let handshake_len = u32::try_from(body.len()).expect("ClientHello fits in u24");
    handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut payload = Vec::new();
    payload.push(0x16);
    payload.extend_from_slice(&[0x03, 0x01]);
    payload.extend_from_slice(
        &u16::try_from(handshake.len())
            .expect("record fits in u16")
            .to_be_bytes(),
    );
    payload.extend_from_slice(&handshake);
    payload
}

/// Один HTTP-запрос целиком.
pub fn http_get(host: &str, seq: u32) -> PacketRecord {
    tcp_packet(HTTP_PORT, seq, TCP_PSH_ACK, &http_request_payload(host))
}

/// UDP DNS-запрос: 192.0.2.10:53000 -> 198.51.100.20:53.
///
/// MVP не мутирует UDP, поэтому фикстура нужна для проверки того, что датаграмма
/// проходит pipeline байт в байт. Контрольные суммы IPv4 и UDP посчитаны здесь,
/// независимо от кода разбора.
pub fn udp_dns() -> PacketRecord {
    const DNS_PORT: u16 = 53;
    const UDP_SOURCE_PORT: u16 = 53_000;
    const UDP_HEADER_LEN: usize = 8;
    const DNS_QUERY: [u8; 8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00];

    let udp_len = UDP_HEADER_LEN + DNS_QUERY.len();
    let total_len = 20 + udp_len;
    let mut packet = vec![0u8; total_len];

    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&0x2345u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&CLIENT_IP);
    packet[16..20].copy_from_slice(&SERVER_IP);
    let ip_checksum = checksum16(&[&packet[..20]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    packet[20..22].copy_from_slice(&UDP_SOURCE_PORT.to_be_bytes());
    packet[22..24].copy_from_slice(&DNS_PORT.to_be_bytes());
    packet[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[28..].copy_from_slice(&DNS_QUERY);

    let mut pseudo_header = Vec::with_capacity(12);
    pseudo_header.extend_from_slice(&CLIENT_IP);
    pseudo_header.extend_from_slice(&SERVER_IP);
    pseudo_header.push(0);
    pseudo_header.push(17);
    pseudo_header.extend_from_slice(&(udp_len as u16).to_be_bytes());
    let udp_checksum = checksum16(&[&pseudo_header, &packet[20..]]);
    // Нулевая UDP-контрольная сумма в IPv4 означает «не проверять»; фикстура
    // передаёт настоящее значение, чтобы байты были правдоподобными.
    let udp_checksum = if udp_checksum == 0 {
        0xffff
    } else {
        udp_checksum
    };
    packet[26..28].copy_from_slice(&udp_checksum.to_be_bytes());

    PacketRecord::new(packet, PacketAddr::outbound())
}

/// Одна TLS-запись целиком.
pub fn tls_client_hello(host: &str, seq: u32) -> PacketRecord {
    tcp_packet(
        HTTPS_PORT,
        seq,
        TCP_PSH_ACK,
        &tls_client_hello_payload(host),
    )
}

/// Режет payload на TCP-сегменты по chunk байт с последовательными seq.
pub fn tcp_segments(payload: &[u8], port: u16, seq0: u32, chunk: usize) -> Vec<PacketRecord> {
    assert!(chunk > 0, "chunk must be non-zero");
    payload
        .chunks(chunk)
        .enumerate()
        .map(|(index, part)| {
            let seq = seq0 + u32::try_from(index * chunk).expect("seq fits in u32");
            tcp_packet(port, seq, TCP_PSH_ACK, part)
        })
        .collect()
}

/// Обрезанный TCP-пакет.
///
/// IPv4-заголовок объявляет полную длину пакета, но буфер обрезан до 24 байт,
/// поэтому даже 20-байтовый TCP-заголовок в него не помещается и разбор обязан
/// отказаться (ParseError::Truncated).
pub fn truncated_tcp() -> PacketRecord {
    let mut record = http_get(ALLOWED_HOST, 1);
    Arc::make_mut(&mut record.bytes).truncate(24);
    record
}

/// Полноценный IPv6/TCP пакет.
///
/// Заголовок IPv6 и TCP-сегмент согласованы, контрольная сумма TCP посчитана по
/// псевдозаголовку IPv6. Пакет отвергается только потому, что MVP разбирает
/// исключительно IPv4 (ParseError::Unsupported), а не из-за обрезки.
pub fn ipv6_tcp() -> PacketRecord {
    let mut bytes = vec![0u8; 40 + 20];

    bytes[0] = 0x60;
    bytes[4..6].copy_from_slice(&20u16.to_be_bytes());
    bytes[6] = 6;
    bytes[7] = 64;
    bytes[8..24].copy_from_slice(&CLIENT_IPV6);
    bytes[24..40].copy_from_slice(&SERVER_IPV6);

    bytes[40..42].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    bytes[42..44].copy_from_slice(&HTTP_PORT.to_be_bytes());
    bytes[44..48].copy_from_slice(&1u32.to_be_bytes());
    bytes[52] = 0x50;
    bytes[53] = TCP_PSH_ACK;
    bytes[54..56].copy_from_slice(&0xffffu16.to_be_bytes());

    let mut pseudo_header = Vec::with_capacity(40);
    pseudo_header.extend_from_slice(&CLIENT_IPV6);
    pseudo_header.extend_from_slice(&SERVER_IPV6);
    pseudo_header.extend_from_slice(&20u32.to_be_bytes());
    pseudo_header.extend_from_slice(&[0, 0, 0, 6]);
    let tcp_checksum = checksum16(&[&pseudo_header, &bytes[40..60]]);
    bytes[56..58].copy_from_slice(&tcp_checksum.to_be_bytes());

    PacketRecord::new(bytes, PacketAddr::outbound().with_ipv6(true))
}

/// Мусор, который не является IP-пакетом.
pub fn not_ip() -> PacketRecord {
    PacketRecord::new(
        vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03],
        PacketAddr::outbound(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use adpi_packet::PacketView;

    #[test]
    fn ipv4_fixtures_have_valid_header_and_tcp_checksums() {
        for record in [http_get(ALLOWED_HOST, 1), tls_client_hello(ALLOWED_HOST, 2)] {
            let bytes = record.bytes.as_slice();
            assert_eq!(checksum16(&[&bytes[..20]]), 0, "IPv4 header checksum");
            let mut pseudo = Vec::new();
            pseudo.extend_from_slice(&bytes[12..20]);
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&((bytes.len() - 20) as u16).to_be_bytes());
            assert_eq!(checksum16(&[&pseudo, &bytes[20..]]), 0, "TCP checksum");
        }
    }

    #[test]
    fn ipv6_fixture_has_valid_tcp_checksum_and_is_unsupported() {
        let record = ipv6_tcp();
        let bytes = record.bytes.as_slice();
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&bytes[8..40]);
        pseudo.extend_from_slice(&20u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        assert_eq!(checksum16(&[&pseudo, &bytes[40..]]), 0);
        assert!(matches!(
            PacketView::parse(bytes, &record.addr),
            Err(adpi_packet::ParseError::Unsupported)
        ));
    }

    #[test]
    fn malformed_fixtures_are_rejected() {
        assert!(matches!(
            PacketView::parse(&truncated_tcp().bytes, &PacketAddr::outbound()),
            Err(adpi_packet::ParseError::Truncated)
        ));
        assert!(matches!(
            PacketView::parse(&not_ip().bytes, &PacketAddr::outbound()),
            Err(adpi_packet::ParseError::Truncated)
        ));
    }
}
