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

/// Идентификатор расширения Encrypted Client Hello (ECH, RFC 9849 draft / 0xfe0d).
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// NameType «host_name» внутри расширения server_name.
const NAME_TYPE_HOST_NAME: u8 = 0;

/// Длина случайного поля ClientHello.
const CLIENT_RANDOM_LEN: usize = 32;

/// Длина заголовка TLS-записи: type, version, length.
const RECORD_HEADER_LEN: usize = 5;

/// Длина заголовка handshake-сообщения: type и трёхбайтовая длина.
const HANDSHAKE_HEADER_LEN: usize = 4;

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

/// Поля ClientHello, нужные стратегиям разделения.
///
/// Все смещения абсолютные и отсчитываются от начала переданного payload, то
/// есть от первого байта TLS-записи. Запись должна содержать одно сообщение
/// ClientHello; разбор не выходит за объявленные длины записи и handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// Смещение данных расширения `server_name` (сразу после 4-байтового
    /// заголовка `[0x00, 0x00, ext_len_hi, ext_len_lo]`).
    pub sni_ext_offset: usize,
    /// Смещение первого байта имени хоста в расширении server_name.
    pub host_name_offset: usize,
    /// Длина имени хоста в байтах.
    pub host_name_len: usize,
    /// Смещение 32-байтового client random.
    pub client_random_offset: usize,
    /// Смещение первого байта данных session id; при пустом id это позиция
    /// сразу после байта длины.
    pub session_id_offset: usize,
    /// Длина session id, 0..=32.
    pub session_id_len: usize,
    /// Полная длина TLS-записи вместе с пятибайтовым заголовком.
    pub record_len: usize,
    /// True, если ClientHello содержит расширение Encrypted Client Hello (`0xfe0d`).
    pub has_ech: bool,
}

/// Разбирает ClientHello и возвращает смещения его полей.
///
/// Смещения отсчитываются от начала payload. Результат пригоден для
/// семантических точек разделения: SNI, середины second-level метки и конца
/// имени хоста.
///
/// # Errors
///
/// Те же ошибки, что и у [`extract_sni`]: payload не является ClientHello
/// (`NotTls`, `NotClientHello`), обрезан (`Truncated`), структурно
/// противоречив (`Malformed`) или не содержит имени хоста (`NoServerName`).
pub fn client_hello_info(payload: &[u8]) -> Result<ClientHelloInfo, TlsError> {
    parse_client_hello_fields(payload).map(|(_, _, info)| info)
}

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
    let (offset, len, _) = parse_client_hello_fields(payload)?;
    let host = payload
        .get(offset..offset + len)
        .ok_or(TlsError::Truncated)?;
    // parse_client_hello_fields already validated UTF-8 for the same slice.
    core::str::from_utf8(host).map_err(|_| TlsError::Malformed)
}

/// Extracts the SNI from a possibly truncated TLS ClientHello handshake.
///
/// QUIC carries the ClientHello in CRYPTO frames that may span several Initial
/// datagrams, so the first datagram often holds only a prefix of the message.
/// Declared handshake and extension lengths are upper bounds here: parsing
/// stops at the first incomplete field and every read stays bounds-checked.
/// Returns `None` when the SNI is not inside the available prefix.
#[must_use]
pub fn extract_sni_from_partial_handshake(message: &[u8]) -> Option<&str> {
    if message.first() != Some(&HANDSHAKE_CLIENT_HELLO) {
        return None;
    }
    // QUIC CRYPTO data spans several Initial datagrams, so the first one
    // carries only a prefix of the ClientHello. The declared length is an
    // upper bound: the body is capped by it, so bytes past the declared
    // ClientHello never contribute an SNI, while an incomplete body stops the
    // parse instead of failing it.
    let declared = message.get(1..HANDSHAKE_HEADER_LEN).map(|bytes| {
        (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
    })?;
    let available = message.len().saturating_sub(HANDSHAKE_HEADER_LEN);
    let body_end = HANDSHAKE_HEADER_LEN.checked_add(declared.min(available))?;
    let body = message.get(HANDSHAKE_HEADER_LEN..body_end)?;
    let mut hello = Cursor::new(body);
    hello.skip(2).ok()?;
    hello.skip(CLIENT_RANDOM_LEN).ok()?;
    let session_id_len = usize::from(hello.u8().ok()?);
    if session_id_len > MAX_SESSION_ID_LEN {
        return None;
    }
    hello.skip(session_id_len).ok()?;
    let cipher_suites_len = usize::from(hello.u16().ok()?);
    if cipher_suites_len == 0 || !cipher_suites_len.is_multiple_of(2) {
        return None;
    }
    hello.skip(cipher_suites_len).ok()?;
    let compression_len = usize::from(hello.u8().ok()?);
    if compression_len == 0 {
        return None;
    }
    hello.skip(compression_len).ok()?;
    if hello.remaining() == 0 {
        return None;
    }
    let declared_extensions = usize::from(hello.u16().ok()?);
    let available = declared_extensions.min(hello.remaining());
    let extensions = hello.take(available).ok()?;
    let (_, name_offset, name_len, _) = parse_extensions_for_host(extensions).ok()?;
    core::str::from_utf8(extensions.get(name_offset..name_offset.checked_add(name_len)?)?).ok()
}

/// Extracts SNI from a bare TLS handshake message without a record header.
///
/// QUIC CRYPTO frames carry TLS handshake messages directly (RFC 9001, section
/// 4.1.1), so the record parser cannot be used: the payload starts with the
/// handshake type and a three-byte length. Offsets are relative to `message`.
///
/// # Errors
///
/// The same errors as [`extract_sni`]: the message is not a ClientHello
/// (`NotClientHello`), truncated (`Truncated`), structurally inconsistent
/// (`Malformed`) or carries no host name (`NoServerName`).
pub fn extract_sni_from_handshake(message: &[u8]) -> Result<&str, TlsError> {
    let (offset, len, _) = parse_client_hello_message(message, 0)?;
    let host = message
        .get(offset..offset + len)
        .ok_or(TlsError::Truncated)?;
    core::str::from_utf8(host).map_err(|_| TlsError::Malformed)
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

/// Разбирает первое handshake-сообщение записи и возвращает имя хоста вместе
/// с абсолютными смещениями остальных полей.
fn parse_client_hello_fields(payload: &[u8]) -> Result<(usize, usize, ClientHelloInfo), TlsError> {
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
    let (host_offset, host_len, mut info) =
        parse_client_hello_message(record_body, RECORD_HEADER_LEN)?;
    // Keep the historical meaning for the TCP path: the declared record length
    // including its five-byte header, even if the record has trailing bytes
    // after the ClientHello message.
    info.record_len = RECORD_HEADER_LEN + record_len;
    Ok((host_offset, host_len, info))
}

/// Разбирает одно bare handshake-сообщение ClientHello.
///
/// `base` — смещение начала сообщения в исходном payload. Для TLS-записи это
/// длина заголовка записи; для сообщения без record-заголовка, как в QUIC
/// CRYPTO (RFC 9001, раздел 4.1.1), это ноль. Общая функция держит offsets и
/// длины согласованными для обоих форматов.
fn parse_client_hello_message(
    message: &[u8],
    base: usize,
) -> Result<(usize, usize, ClientHelloInfo), TlsError> {
    let mut handshake = Cursor::new(message);
    if handshake.u8()? != HANDSHAKE_CLIENT_HELLO {
        return Err(TlsError::NotClientHello);
    }
    let message_len = handshake.u24()?;
    let body = handshake.take(message_len)?;

    let body_offset = base
        .checked_add(HANDSHAKE_HEADER_LEN)
        .ok_or(TlsError::Truncated)?;

    let mut hello = Cursor::new(body);
    hello.skip(2)?; // legacy_version
    let client_random_offset = body_offset + hello.position();
    hello.skip(CLIENT_RANDOM_LEN)?;

    let session_id_len = usize::from(hello.u8()?);
    if session_id_len > MAX_SESSION_ID_LEN {
        return Err(TlsError::Malformed);
    }
    let session_id_offset = body_offset + hello.position();
    hello.skip(session_id_len)?;

    let cipher_suites_len = usize::from(hello.u16()?);
    if cipher_suites_len == 0 || !cipher_suites_len.is_multiple_of(2) {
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
    let extensions_offset = body_offset + hello.position();
    let extensions = hello.take(extensions_len)?;

    let (sni_ext_relative, host_relative, host_name_len, has_ech) =
        parse_extensions_for_host(extensions)?;
    let sni_ext_offset = extensions_offset + sni_ext_relative;
    let host_name_offset = extensions_offset + host_relative;
    Ok((
        host_name_offset,
        host_name_len,
        ClientHelloInfo {
            sni_ext_offset,
            host_name_offset,
            host_name_len,
            client_random_offset,
            session_id_offset,
            session_id_len,
            record_len: body_offset + body.len(),
            has_ech,
        },
    ))
}

/// Идёт по расширениям и возвращает смещение данных расширения `server_name`
/// вместе со смещением и длиной первого `host_name` относительно начала блока
/// расширений, а также признак наличия расширения Encrypted Client Hello.
fn parse_extensions_for_host(extensions: &[u8]) -> Result<(usize, usize, usize, bool), TlsError> {
    let mut cursor = Cursor::new(extensions);
    let mut sni: Option<(usize, usize, usize)> = None;
    let mut has_ech = false;

    while cursor.remaining() > 0 {
        let extension_type = match cursor.u16() {
            Ok(value) => value,
            Err(_) if sni.is_some() => break,
            Err(err) => return Err(err),
        };
        let extension_len = match cursor.u16() {
            Ok(value) => usize::from(value),
            Err(_) if sni.is_some() => break,
            Err(err) => return Err(err),
        };
        let data_offset = cursor.position();
        let data = match cursor.take(extension_len) {
            Ok(slice) => slice,
            Err(_) if sni.is_some() => break,
            Err(err) => return Err(err),
        };

        if extension_type == EXT_ENCRYPTED_CLIENT_HELLO {
            has_ech = true;
        } else if extension_type == EXTENSION_SERVER_NAME && sni.is_none() {
            let (name_offset, name_len) = parse_server_name(data, data_offset)?;
            sni = Some((data_offset, name_offset, name_len));
        }
    }

    let (data_offset, name_offset, name_len) = sni.ok_or(TlsError::NoServerName)?;
    Ok((data_offset, name_offset, name_len, has_ech))
}

/// Разбирает ServerNameList и возвращает первый host_name вместе со смещением
/// относительно начала extensions.
fn parse_server_name(data: &[u8], base: usize) -> Result<(usize, usize), TlsError> {
    let mut list = Cursor::new(data);
    let list_len = usize::from(list.u16()?);
    let entries_offset = base + list.position();
    let entries = list.take(list_len)?;

    let mut cursor = Cursor::new(entries);
    while cursor.remaining() > 0 {
        let name_type = cursor.u8()?;
        let name_len = usize::from(cursor.u16()?);
        let name_offset = entries_offset + cursor.position();
        let name = cursor.take(name_len)?;

        if name_type != NAME_TYPE_HOST_NAME || name.is_empty() {
            continue;
        }

        core::str::from_utf8(name).map_err(|_| TlsError::Malformed)?;
        return Ok((name_offset, name_len));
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

    const fn position(&self) -> usize {
        self.offset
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

    /// Builds one well-formed single-record ClientHello with an optional
    /// session id. The layout mirrors what a browser sends: one cipher suite,
    /// null compression and server_name plus supported_versions extensions.
    fn synthetic_client_hello(sni: &str, session_id: &[u8]) -> Vec<u8> {
        assert!(session_id.len() <= MAX_SESSION_ID_LEN);
        let name = sni.as_bytes();

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5a; CLIENT_RANDOM_LEN]);
        body.push(u8::try_from(session_id.len()).expect("session id fits"));
        body.extend_from_slice(session_id);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);

        let mut extensions = Vec::new();
        let list_len = 1 + 2 + name.len();
        extensions.extend_from_slice(&[0x00, 0x00]);
        extensions.extend_from_slice(
            &u16::try_from(2 + list_len)
                .expect("SNI extension fits")
                .to_be_bytes(),
        );
        extensions.extend_from_slice(
            &u16::try_from(list_len)
                .expect("SNI list fits")
                .to_be_bytes(),
        );
        extensions.push(0);
        extensions.extend_from_slice(
            &u16::try_from(name.len())
                .expect("SNI name fits")
                .to_be_bytes(),
        );
        extensions.extend_from_slice(name);
        extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        body.extend_from_slice(
            &u16::try_from(extensions.len())
                .expect("extensions fit")
                .to_be_bytes(),
        );
        body.extend_from_slice(&extensions);

        let handshake_len = u32::try_from(body.len()).expect("handshake fits");
        let mut handshake = vec![HANDSHAKE_CLIENT_HELLO];
        handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![TLS_CONTENT_TYPE_HANDSHAKE, 3, 1];
        record.extend_from_slice(
            &u16::try_from(handshake.len())
                .expect("record fits")
                .to_be_bytes(),
        );
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extract_sni_from_handshake_accepts_a_bare_client_hello() {
        let record = synthetic_client_hello("discord.com", &[]);
        let message = &record[RECORD_HEADER_LEN..];
        assert_eq!(
            extract_sni_from_handshake(message),
            Ok("discord.com"),
            "QUIC CRYPTO carries the handshake message without a record header"
        );
        assert_eq!(
            extract_sni_from_handshake(&record),
            Err(TlsError::NotClientHello),
            "a record-framed payload is not a bare handshake message"
        );
        assert_eq!(extract_sni_from_handshake(&[]), Err(TlsError::Truncated));
    }

    #[test]
    fn client_hello_info_reports_offsets_without_a_session_id() {
        let payload = synthetic_client_hello("discord.com", &[]);
        let info = client_hello_info(&payload).expect("fixture is a valid ClientHello");

        assert_eq!(info.client_random_offset, 11);
        assert_eq!(info.session_id_offset, 44);
        assert_eq!(info.session_id_len, 0);
        assert_eq!(info.sni_ext_offset, 56);
        assert_eq!(info.host_name_offset, 61);
        assert_eq!(info.host_name_len, "discord.com".len());
        assert_eq!(info.record_len, payload.len());
        assert_eq!(extract_sni(&payload), Ok("discord.com"));
    }

    #[test]
    fn client_hello_info_reports_a_copied_session_id() {
        let session_id = [0xa5; 16];
        let payload = synthetic_client_hello("www.youtube.com", &session_id);
        let info = client_hello_info(&payload).expect("fixture is a valid ClientHello");

        assert_eq!(info.client_random_offset, 11);
        assert_eq!(info.session_id_offset, 44);
        assert_eq!(info.session_id_len, 16);
        assert_eq!(
            &payload[info.session_id_offset..info.session_id_offset + info.session_id_len],
            &session_id
        );
        assert_eq!(info.sni_ext_offset, 72);
        assert_eq!(info.host_name_offset, 77);
        assert_eq!(
            &payload[info.host_name_offset..info.host_name_offset + info.host_name_len],
            b"www.youtube.com"
        );
        assert_eq!(info.record_len, payload.len());
    }

    #[test]
    fn client_hello_info_fails_closed_on_truncated_or_malformed_input() {
        let mut truncated = synthetic_client_hello("discord.com", &[]);
        truncated.pop();
        assert_eq!(client_hello_info(&truncated), Err(TlsError::Truncated));

        let mut malformed = synthetic_client_hello("discord.com", &[]);
        malformed[43] = 33; // session id length above the 32-byte maximum
        assert_eq!(client_hello_info(&malformed), Err(TlsError::Malformed));

        let not_tls = [0x47_u8, 0x45, 0x54, 0x20];
        assert_eq!(client_hello_info(&not_tls), Err(TlsError::Truncated));
    }

    /// Builds a ClientHello with explicit raw extensions.
    fn synthetic_client_hello_with_extensions(extensions: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x5a; CLIENT_RANDOM_LEN]);
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression methods
        body.extend_from_slice(
            &u16::try_from(extensions.len())
                .expect("extensions fit")
                .to_be_bytes(),
        );
        body.extend_from_slice(extensions);

        let handshake_len = u32::try_from(body.len()).expect("handshake fits");
        let mut handshake = vec![HANDSHAKE_CLIENT_HELLO];
        handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![TLS_CONTENT_TYPE_HANDSHAKE, 3, 1];
        record.extend_from_slice(
            &u16::try_from(handshake.len())
                .expect("record fits")
                .to_be_bytes(),
        );
        record.extend_from_slice(&handshake);
        record
    }

    fn sni_extension(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let list_len = 1 + 2 + name.len();
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXTENSION_SERVER_NAME.to_be_bytes());
        ext.extend_from_slice(&u16::try_from(2 + list_len).expect("fits").to_be_bytes());
        ext.extend_from_slice(&u16::try_from(list_len).expect("fits").to_be_bytes());
        ext.push(NAME_TYPE_HOST_NAME);
        ext.extend_from_slice(&u16::try_from(name.len()).expect("fits").to_be_bytes());
        ext.extend_from_slice(name);
        ext
    }

    fn ech_extension() -> Vec<u8> {
        // Minimal 0xfe0d extension header + 4-byte placeholder payload.
        vec![0xfe, 0x0d, 0x00, 0x04, 0x00, 0x01, 0x02, 0x03]
    }

    #[test]
    fn client_hello_info_detects_ech_before_after_and_absent() {
        let absent = synthetic_client_hello("example.com", &[]);
        let info = client_hello_info(&absent).expect("valid ClientHello");
        assert!(!info.has_ech);

        let mut before = ech_extension();
        before.extend_from_slice(&sni_extension("outer.example.com"));
        let before_record = synthetic_client_hello_with_extensions(&before);
        let info =
            client_hello_info(&before_record).expect("valid ClientHello with ECH before SNI");
        assert!(info.has_ech);
        assert_eq!(extract_sni(&before_record), Ok("outer.example.com"));

        let mut after = sni_extension("outer.example.com");
        after.extend_from_slice(&ech_extension());
        let after_record = synthetic_client_hello_with_extensions(&after);
        let info = client_hello_info(&after_record).expect("valid ClientHello with ECH after SNI");
        assert!(info.has_ech);
        assert_eq!(extract_sni(&after_record), Ok("outer.example.com"));
    }

    #[test]
    fn extract_sni_still_fails_when_ech_present_without_sni() {
        let only_ech = synthetic_client_hello_with_extensions(&ech_extension());
        assert_eq!(extract_sni(&only_ech), Err(TlsError::NoServerName));
        assert_eq!(client_hello_info(&only_ech), Err(TlsError::NoServerName));
    }

    #[test]
    fn truncated_extension_after_sni_is_bounds_safe() {
        let mut ext = sni_extension("outer.example.com");
        // Declared length 10, only 2 bytes present.
        ext.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x0a, 0x01, 0x02]);
        let record = synthetic_client_hello_with_extensions(&ext);
        let info = client_hello_info(&record).expect("SNI already parsed before truncation");
        assert!(!info.has_ech);
        assert_eq!(extract_sni(&record), Ok("outer.example.com"));

        let mut ext_before_sni = vec![0xfe, 0x0d, 0x00, 0x0a, 0x01, 0x02];
        ext_before_sni.extend_from_slice(&sni_extension("outer.example.com"));
        let record = synthetic_client_hello_with_extensions(&ext_before_sni);
        assert_eq!(client_hello_info(&record), Err(TlsError::Truncated));
    }
}
