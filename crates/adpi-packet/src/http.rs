//! Извлечение домена из HTTP/1.x запроса.
//!
//! Домен берётся из absolute-form request-target (proxy-запрос), из authority-form
//! (CONNECT) или из заголовка Host (RFC 7230). Заголовки разбираются побайтово и
//! без аллокаций; тело запроса не читается.
//!
//! Порт из значения отделяется. IP-литерал в любой authority-форме (IPv4,
//! IPv4 с точкой в конце, IPv6 в скобках и без, с портом и без) доменом не
//! считается и даёт IpLiteral: MVP работает только с IPv4 и DNS-именами,
//! поэтому такой поток уходит direct, не попадая в resolver fallback.

/// Максимальная длина method-токена.
const MAX_METHOD_LEN: usize = 8;

/// Максимальная длина request-target, которую имеет смысл разбирать.
const MAX_TARGET_LEN: usize = 2_048;

/// Префикс версии HTTP в строке запроса.
const HTTP_VERSION_PREFIX: &[u8] = b"HTTP/";

/// Методы HTTP, которые MVP распознаёт как запрос.
const METHODS: [&[u8]; 9] = [
    b"GET", b"HEAD", b"POST", b"PUT", b"DELETE", b"CONNECT", b"OPTIONS", b"TRACE", b"PATCH",
];

/// Reason a domain could not be extracted from an HTTP request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpError {
    /// Payload не начинается с корректного HTTP-запроса.
    NotHttp,
    /// Данные закончились раньше конца строки запроса или заголовков.
    Truncated,
    /// Строка запроса или значение заголовка противоречат себе.
    Malformed,
    /// Authority — IP-литерал, а не доменное имя.
    ///
    /// Отдельный вариант нужен классификатору: литерал — законченный ответ
    /// без домена, а не мусор, и подменять его кэшем resolver нельзя.
    IpLiteral,
    /// В запросе нет заголовка Host и нет absolute-form authority.
    NoHost,
}

impl core::fmt::Display for HttpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let message = match self {
            Self::NotHttp => "payload is not an HTTP/1.x request",
            Self::Truncated => "HTTP request is incomplete",
            Self::Malformed => "HTTP request line or host value is malformed",
            Self::IpLiteral => "HTTP authority is an IP literal, not a domain name",
            Self::NoHost => "HTTP request carries no host",
        };
        f.write_str(message)
    }
}

impl std::error::Error for HttpError {}

/// Извлекает домен из payload одного TCP-сегмента HTTP-запроса.
///
/// Возвращает значение как оно записано в запросе, без порта: нормализацию
/// (нижний регистр, снятие точки, проверку меток) делает DomainName. Если
/// найденный Host или authority — IP-литерал, возвращается IpLiteral; прочий
/// непригодный Host даёт Malformed, и вызывающий отправляет пакет direct.
///
/// # Errors
///
/// Возвращает HttpError, когда payload не является HTTP-запросом, обрезан или не
/// содержит домена.
pub fn extract_http_host(payload: &[u8]) -> Result<&str, HttpError> {
    let (method, after_method) = split_method(payload)?;
    let (target, after_target) = split_target(after_method)?;

    // absolute-form: "GET http://example.com/path HTTP/1.1". По RFC 7230
    // authority из request-target важнее заголовка Host.
    if let Some(authority) = absolute_form_authority(target) {
        return authority_host(authority);
    }

    // authority-form: "CONNECT example.com:443 HTTP/1.1".
    if method == b"CONNECT" {
        return authority_host(target);
    }

    if after_target.len() < HTTP_VERSION_PREFIX.len() {
        return Err(HttpError::Truncated);
    }
    if !after_target.starts_with(HTTP_VERSION_PREFIX) {
        return Err(HttpError::NotHttp);
    }

    let Some(newline) = after_target.iter().position(|byte| *byte == b'\n') else {
        return Err(HttpError::Truncated);
    };

    host_header(&after_target[newline + 1..])
}

/// Отделяет method от остатка строки запроса.
fn split_method(payload: &[u8]) -> Result<(&[u8], &[u8]), HttpError> {
    for (index, byte) in payload.iter().enumerate() {
        if *byte == b' ' {
            let method = &payload[..index];
            if !METHODS.contains(&method) {
                return Err(HttpError::NotHttp);
            }
            return Ok((method, &payload[index + 1..]));
        }
        if !byte.is_ascii_uppercase() || index >= MAX_METHOD_LEN {
            return Err(HttpError::NotHttp);
        }
    }

    Err(HttpError::Truncated)
}

/// Отделяет request-target от версии HTTP.
fn split_target(rest: &[u8]) -> Result<(&[u8], &[u8]), HttpError> {
    match rest
        .iter()
        .take(MAX_TARGET_LEN)
        .position(|byte| *byte == b' ')
    {
        Some(space) => {
            let target = &rest[..space];
            if target.is_empty() {
                return Err(HttpError::Malformed);
            }
            Ok((target, &rest[space + 1..]))
        }
        None if rest.len() > MAX_TARGET_LEN => Err(HttpError::Malformed),
        None => Err(HttpError::Truncated),
    }
}

/// Возвращает authority из absolute-form target, если target в такой форме.
fn absolute_form_authority(target: &[u8]) -> Option<&[u8]> {
    let rest = strip_scheme(target, b"http://").or_else(|| strip_scheme(target, b"https://"))?;
    let end = rest
        .iter()
        .position(|byte| matches!(byte, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());

    Some(&rest[..end])
}

/// Снимает схему из target без учёта регистра.
fn strip_scheme<'a>(target: &'a [u8], scheme: &[u8]) -> Option<&'a [u8]> {
    if target.len() >= scheme.len() && target[..scheme.len()].eq_ignore_ascii_case(scheme) {
        Some(&target[scheme.len()..])
    } else {
        None
    }
}

/// Ищет заголовок Host и возвращает его значение без порта.
///
/// Строки разделяются по LF, необязательный CR перед LF снимается: так
/// разбираются и строгие CRLF-запросы, и запросы с одиночным LF.
fn host_header(headers: &[u8]) -> Result<&str, HttpError> {
    let mut rest = headers;

    loop {
        let Some(newline) = rest.iter().position(|byte| *byte == b'\n') else {
            return Err(HttpError::Truncated);
        };

        let mut line = &rest[..newline];
        rest = &rest[newline + 1..];

        if let Some(b'\r') = line.last() {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            // Пустая строка — конец заголовков.
            return Err(HttpError::NoHost);
        }

        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);

        if name.eq_ignore_ascii_case(b"host") {
            let value = trim_ows(&value[1..]);
            if value.is_empty() {
                return Err(HttpError::Malformed);
            }
            return authority_host(value);
        }
    }
}

/// Снимает userinfo и порт с authority и проверяет, что остаток пригоден.
fn authority_host(authority: &[u8]) -> Result<&str, HttpError> {
    let host_and_port = match authority.iter().rposition(|byte| *byte == b'@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };

    if host_and_port.is_empty() {
        return Err(HttpError::Malformed);
    }
    if host_and_port[0] == b'[' {
        // Скобочный IPv6-литерал, возможно с портом: адрес, не домен.
        return Err(HttpError::IpLiteral);
    }
    if is_ipv6_literal(host_and_port) {
        // IPv6 без скобок: в Host это адрес, а не FQDN.
        return Err(HttpError::IpLiteral);
    }

    let host = match host_and_port.iter().position(|byte| *byte == b':') {
        Some(colon) => {
            let port = &host_and_port[colon + 1..];
            if port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
                return Err(HttpError::Malformed);
            }
            &host_and_port[..colon]
        }
        None => host_and_port,
    };

    if host.is_empty() {
        return Err(HttpError::Malformed);
    }

    let host = core::str::from_utf8(host).map_err(|_| HttpError::Malformed)?;
    if is_ip_literal(host) {
        return Err(HttpError::IpLiteral);
    }
    Ok(host)
}

/// true, когда значение — IPv6-литерал без скобок, возможно с точкой в конце.
fn is_ipv6_literal(host: &[u8]) -> bool {
    let Ok(host) = core::str::from_utf8(host) else {
        return false;
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    host.parse::<std::net::Ipv6Addr>().is_ok()
}

/// true, когда host — IPv4/IPv6-литерал, возможно с точкой в конце.
///
/// Хвостовая точка допустима и в FQDN, и в записи адреса, но IP-литерал от неё
/// доменом не становится: DomainName иначе принял бы "1.2.3.4." за имя.
fn is_ip_literal(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Убирает пробелы и табуляции по краям значения заголовка.
fn trim_ows(value: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = value.len();

    while start < end && matches!(value[start], b' ' | b'\t') {
        start += 1;
    }
    while end > start && matches!(value[end - 1], b' ' | b'\t') {
        end -= 1;
    }

    &value[start..end]
}
