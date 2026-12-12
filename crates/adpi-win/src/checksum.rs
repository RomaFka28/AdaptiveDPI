//! Проверка контрольных сумм IPv4/TCP перед reinject.
//!
//! Контракт WinDivert 2.2.2 (инъекция пакета в `sys/windivert.c`) различает
//! два случая по флагу `WINDIVERT_ADDRESS`:
//!
//! * флаг **выставлен** — байты суммы уже верны, и WinDivert оставляет их
//!   как есть;
//! * флаг **снят** — драйвер сам пересчитывает эту сумму при отправке,
//!   вызывая внутренний helper (`WinDivertHelperCalcChecksums`); суммы с
//!   выставленным флагом при этом остаются как есть.
//!
//! Адаптер helper не вызывает: он только выставляет флаги по фактическим
//! байтам. Поэтому `IPChecksum`/`TCPChecksum` ставятся, лишь когда сумма в
//! отправляемых байтах верна; иначе флаг остаётся снятым, и сумму
//! пересчитает драйвер. Стратегия, которая меняет байты и оставляет флаг
//! выставленным, обязана пересчитать сумму в этих байтах сама.
//!
//! Единственное исключение — директива `PacketAddr::preserve_tcp_checksum` от
//! стратегии `badsum`: она велит выставить `TCP_CHECKSUM` несмотря на
//! неверную сумму, чтобы WinDivert оставил испорченные байты подделки как есть.
//! Директива ставится только на синтетический impostor-пакет и никогда — на
//! реальный сегмент.
//!
//! Байты здесь не меняются — меняется только описание для драйвера.
//!
//! Поведение драйвера взято из исходников и документации, а не измерено:
//! живая проверка на реальном WinDivert заблокирована до Task 14.

use adpi_packet::{ipv4_header_checksum, tcp_checksum};

/// Смещение поля контрольной суммы в IPv4-заголовке.
const IPV4_CHECKSUM_OFFSET: usize = 10;

/// Смещение поля контрольной суммы в TCP-заголовке.
const TCP_CHECKSUM_OFFSET: usize = 16;

/// Какие контрольные суммы пакета верны.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChecksumState {
    /// Контрольная сумма IPv4-заголовка верна.
    pub ip: bool,
    /// Контрольная сумма TCP верна.
    pub tcp: bool,
}

/// Проверяет контрольные суммы пакета, не изменяя его байты.
///
/// Ошибка разбора обнуляет только свой флаг: не IPv4 или обрезанный
/// заголовок оставляют `ip == false`, не TCP — `tcp == false`. Снятый
/// флаг безопасен: он не утверждает, что сумма верна, и тогда WinDivert
/// пересчитает эту сумму при отправке.
///
/// UDP-сумма не проверяется и не заявляется никогда: MVP не трансформирует
/// UDP, а выставленный без проверки `UDPChecksum` заставил бы WinDivert
/// довериться неверным байтам.
#[must_use]
pub fn inspect(bytes: &[u8]) -> ChecksumState {
    let ip = match ipv4_header_checksum(bytes) {
        Ok(expected) => stored_u16(bytes, IPV4_CHECKSUM_OFFSET)
            .is_some_and(|stored| checksum_matches(expected, stored)),
        Err(_) => false,
    };

    let tcp = match tcp_checksum(bytes) {
        Ok(expected) => ipv4_header_len(bytes)
            .and_then(|header_len| header_len.checked_add(TCP_CHECKSUM_OFFSET))
            .and_then(|offset| stored_u16(bytes, offset))
            .is_some_and(|stored| checksum_matches(expected, stored)),
        Err(_) => false,
    };

    ChecksumState { ip, tcp }
}

/// Длина IPv4-заголовка в байтах, если первый байт описывает IPv4.
fn ipv4_header_len(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let version_and_len = bytes[0];
    if version_and_len >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(version_and_len & 0x0f) * 4;
    if header_len < 20 || bytes.len() < header_len {
        return None;
    }
    Some(header_len)
}

/// Читает 16-битное поле в сетевом порядке.
fn stored_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

/// Сравнивает вычисленную сумму с полем пакета.
///
/// По RFC 1071 ноль и `0xFFFF` кодируют одну и ту же сумму, поэтому оба
/// представления считаются верными.
fn checksum_matches(expected: u16, stored: u16) -> bool {
    expected == stored || (stored == 0 && expected == u16::MAX)
}
