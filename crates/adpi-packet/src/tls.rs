//! Извлечение SNI из TLS ClientHello без расшифровки трафика.
//!
//! Читается только открытая часть handshake: заголовок TLS-записи, заголовок
//! сообщения handshake и расширение server_name (RFC 6066). Ключи, сертификаты
//! и зашифрованные записи не разбираются.
//!
//! Ограничение MVP: ClientHello должен уместиться в одну TLS-запись. Если
//! handshake разрезан на несколько записей, функция возвращает Truncated, и
//! поток уходит direct — это fail-open, а не потеря пакета.

/// Content type of a TLS handshake record.
pub const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;

/// Тип сообщения handshake «ClientHello».
const HANDSHAKE_CLIENT_HELLO: u8 = 1;

/// Идентификатор расширения server_name.
const EXTENSION_SERVER_NAME: u16 = 0;

/// NameType «host_name» внутри расширения server_name.
const NAME_TYPE_HOST_NAME: u8 = 0;

/// Длина случайного поля ClientHello.
const CLIENT_RANDOM_LEN: usize = 32;

/// Длина заголовка TLS-записи: type, version, length.
const RECORD_HEADER_LEN: usize = 5;

/// Максимальная длина session id в ClientHello.
const MAX_SESSION_ID_LEN: usize = 32;

/// Reason a TLS ClientHello could not yield a server name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsError {
    /// Payload не является handshake-записью TLS.
    NotTls,
    /// Первое handshake-сообщение — не ClientHello.
    NotClientHello,
    /// Данные закончились раньше объявленной длины.
    Truncated,
    /// Поля структуры противоречат друг другу.
    Malformed,
    /// В ClientHello нет расширения server_name или имени хоста в нём.
    NoServerName,
}

impl core::fmt::Display for TlsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::NotTls => "payload is not a TLS handshake record",
            Self::NotClientHello => "handshake message is not a ClientHello",
            Self::Truncated => "TLS record is shorter than its declared length",
            Self::Malformed => "TLS ClientHello structure is inconsistent",
            Self::NoServerName => "ClientHello carries no server name",
        };
        f.write_str(message)
    }
}

impl std::error::Error for TlsError {}

/// Извлекает SNI из payload одного TCP-сегмента.
///
/// Возвращает имя хоста как оно записано в ClientHello: нормализацию (нижний
/// регистр, снятие точки, проверку меток) делает DomainName.
///
/// # Errors
///
/// Возвращает TlsError, когда payload не является ClientHello, обрезан или не
/// содержит имени хоста. Любая ошибка для вызывающего означает «домен
/// неизвестен», то есть direct.
pub fn extract_sni(payload: &[u8]) -> Result<&str, TlsError> {
    let mut record = Cursor::new(payload);

    if record.remaining() < RECORD_HEADER_LEN {
        // Пустой или частичный заголовок: не хватает данных, а не структуры.
        return Err(TlsError::Truncated);
    }
    if record.u8()? != TLS_CONTENT_TYPE_HANDSHAKE {
        return Err(TlsError::NotTls);
    }
    if record.u8()? != 3 {
        return Err(TlsError::NotTls);
    }
    record.skip(1)?; // minor version: TLS 1.0..1.3 делят major 3

    let record_len = usize::from(record.u16()?);
    if record_len == 0 {
        return Err(TlsError::Malformed);
    }
    let record_body = record.take(record_len)?;

    parse_client_hello(record_body)
}

/// Возвращает объявленную длину одной TLS-записи ClientHello.
///
/// В отличие от [`extract_sni`], функция принимает непрерывный префикс записи:
/// для проверки framing достаточно первых девяти байтов. Байты после первой
/// записи отвергаются, чтобы пересборка не классифицировала поток с несколькими
/// записями как один ClientHello.
///
/// # Errors
///
/// `Truncated` означает неполный заголовок, `NotTls` — другой content type или
/// major version, `NotClientHello` — другой handshake type, `Malformed` —
/// несогласованные длины или байты после первой записи.
pub fn client_hello_record_len(payload: &[u8]) -> Result<usize, TlsError> {
    if payload.len() < RECORD_HEADER_LEN + 4 {
        return Err(TlsError::Truncated);
    }
    if payload[0] != TLS_CONTENT_TYPE_HANDSHAKE || payload[1] != 3 {
        return Err(TlsError::NotTls);
    }

    let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
    if record_len < 4 {
        return Err(TlsError::Malformed);
    }
    let record_end = RECORD_HEADER_LEN
        .checked_add(record_len)
        .ok_or(TlsError::Malformed)?;
    if payload.len() > record_end {
        return Err(TlsError::Malformed);
    }
    if payload[RECORD_HEADER_LEN] != HANDSHAKE_CLIENT_HELLO {
        return Err(TlsError::NotClientHello);
    }

    let handshake_len =
        (usize::from(payload[6]) << 16) | (usize::from(payload[7]) << 8) | usize::from(payload[8]);
    if handshake_len.checked_add(4) != Some(record_len) {
        return Err(TlsError::Malformed);
    }

    Ok(record_end)
}

/// Разбирает первое handshake-сообщение записи и достаёт server_name.
fn parse_client_hello(record_body: &[u8]) -> Result<&str, TlsError> {
    let mut handshake = Cursor::new(record_body);

    if handshake.u8()? != HANDSHAKE_CLIENT_HELLO {
        return Err(TlsError::NotClientHello);
    }
    let message_len = handshake.u24()?;
    let body = handshake.take(message_len)?;

    let mut hello = Cursor::new(body);
    hello.skip(2)?; // legacy_version
    hello.skip(CLIENT_RANDOM_LEN)?;

    let session_id_len = usize::from(hello.u8()?);
    if session_id_len > MAX_SESSION_ID_LEN {
        return Err(TlsError::Malformed);
    }
    hello.skip(session_id_len)?;

    let cipher_suites_len = usize::from(hello.u16()?);
    if cipher_suites_len == 0 || cipher_suites_len % 2 != 0 {
        return Err(TlsError::Malformed);
    }
    hello.skip(cipher_suites_len)?;

    let compression_len = usize::from(hello.u8()?);
    if compression_len == 0 {
        return Err(TlsError::Malformed);
    }
    hello.skip(compression_len)?;

    // В TLS 1.0-1.2 расширения необязательны: без них SNI отсутствует.
    if hello.remaining() == 0 {
        return Err(TlsError::NoServerName);
    }

    let extensions_len = usize::from(hello.u16()?);
    let extensions = hello.take(extensions_len)?;

    parse_extensions(extensions)
}

/// Идёт по расширениям и возвращает первый host_name из server_name.
fn parse_extensions(extensions: &[u8]) -> Result<&str, TlsError> {
    let mut cursor = Cursor::new(extensions);

    while cursor.remaining() > 0 {
        let extension_type = cursor.u16()?;
        let extension_len = usize::from(cursor.u16()?);
        let data = cursor.take(extension_len)?;

        if extension_type == EXTENSION_SERVER_NAME {
            return parse_server_name(data);
        }
    }

    Err(TlsError::NoServerName)
}

/// Разбирает ServerNameList и возвращает первый host_name.
fn parse_server_name(data: &[u8]) -> Result<&str, TlsError> {
    let mut list = Cursor::new(data);
    let list_len = usize::from(list.u16()?);
    let entries = list.take(list_len)?;

    let mut cursor = Cursor::new(entries);
    while cursor.remaining() > 0 {
        let name_type = cursor.u8()?;
        let name_len = usize::from(cursor.u16()?);
        let name = cursor.take(name_len)?;

        if name_type != NAME_TYPE_HOST_NAME || name.is_empty() {
            continue;
        }

        return core::str::from_utf8(name).map_err(|_| TlsError::Malformed);
    }

    Err(TlsError::NoServerName)
}

/// Курсор по байтам с проверкой границ: каждая ошибка — Truncated.
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], TlsError> {
        let end = self.offset.checked_add(len).ok_or(TlsError::Truncated)?;
        if end > self.bytes.len() {
            return Err(TlsError::Truncated);
        }

        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn skip(&mut self, len: usize) -> Result<(), TlsError> {
        self.take(len).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8, TlsError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, TlsError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u24(&mut self) -> Result<usize, TlsError> {
        let bytes = self.take(3)?;
        Ok((usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed_client_hello(record_len: u16, handshake_len: u32) -> Vec<u8> {
        let mut bytes = vec![TLS_CONTENT_TYPE_HANDSHAKE, 3, 1, 0, 0];
        bytes[3..5].copy_from_slice(&record_len.to_be_bytes());
        bytes.push(HANDSHAKE_CLIENT_HELLO);
        bytes.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
        bytes
    }

    #[test]
    fn client_hello_record_len_accepts_a_complete_single_record() {
        let mut payload = framed_client_hello(8, 4);
        payload.extend_from_slice(&[0; 4]);
        assert_eq!(client_hello_record_len(&payload), Ok(payload.len()));
    }

    #[test]
    fn client_hello_record_len_reports_the_extent_of_an_incomplete_prefix() {
        let payload = framed_client_hello(8, 4);
        assert_eq!(client_hello_record_len(&payload), Ok(13));
    }

    #[test]
    fn client_hello_record_len_rejects_trailing_bytes() {
        let mut payload = framed_client_hello(8, 4);
        payload.extend_from_slice(&[0x17, 0x03, 0x03, 0, 0]);
        assert_eq!(client_hello_record_len(&payload), Err(TlsError::Malformed));
    }

    #[test]
    fn client_hello_record_len_rejects_inconsistent_handshake_length() {
        let payload = framed_client_hello(8, 3);
        assert_eq!(client_hello_record_len(&payload), Err(TlsError::Malformed));
    }

    #[test]
    fn client_hello_record_len_rejects_another_handshake_type() {
        let mut payload = framed_client_hello(8, 4);
        payload[5] = 2;
        assert_eq!(
            client_hello_record_len(&payload),
            Err(TlsError::NotClientHello)
        );
    }

    #[test]
    fn client_hello_record_len_rejects_a_short_header() {
        assert_eq!(
            client_hello_record_len(&[TLS_CONTENT_TYPE_HANDSHAKE, 3, 1, 0, 8]),
            Err(TlsError::Truncated)
        );
    }
}
