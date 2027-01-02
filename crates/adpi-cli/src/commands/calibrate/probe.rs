use std::cmp::Reverse;
#[cfg(test)]
use std::collections::hash_map::RandomState;
use std::collections::BTreeSet;
#[cfg(test)]
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use adpi_win::doh::{
    self, DohError, HttpsBodyProbeOutcome, HttpsResponseOutcome, WsUpgradeResponse,
};

use super::super::{dns_verdict, system_is_sinkhole};
use super::{CalibrateIpc, CalibrateService, CliFailure, OverrideGuard};

pub(super) const CONTROL_DOMAIN: &str = "example.com";
const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const STAGE2_TIMEOUT: Duration = Duration::from_secs(6);
const DEEP_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const STAGE2_MAX_BODY_BYTES: usize = 24 * 1024;
pub(crate) const YOUTUBE_VOLUME_MAX_BODY_BYTES: usize = 1_536 * 1024;
pub(crate) const DISCORD_APP_MAX_BODY_BYTES: usize = 512 * 1024;
pub(crate) const DISCORD_CDN_MAX_BODY_BYTES: usize = 64 * 1024;
pub(crate) const YOUTUBE_CDN_204_MAX_BODY_BYTES: usize = 4 * 1024;
pub(crate) const YOUTUBE_CDN_MAX_DISCOVERY_ATTEMPTS: usize = 3;
pub(crate) const BLOCK_NOTICE_SIZE_THRESHOLD: usize = 16_384;
pub(crate) const PNG_MAGIC: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
#[cfg(test)]
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
#[cfg(test)]
const WS_MAX_HEADER_BYTES: usize = 16 * 1024;
const ATTEMPTS_PER_PHASE: usize = 2;
const TOP_RECHECK_COUNT: usize = 2;
const TEST_OVERRIDE_TTL_SECS: u64 = 12;
const HTTPS_PORT: u16 = 443;
const SERVER_HELLO_MIN_LEN: usize = 9;
const SERVER_HELLO_READ_BUF: usize = 512;

const PREFERRED_STRATEGY_ORDER: [&str; 7] = [
    "tls_multidisorder",
    "tls_fake_sni",
    "tls_fake_badsum",
    "tls_fake_md5",
    "tls_split_wssize",
    "tls_split",
    "tls_fake_autottl",
];

/// Расширенный порядок кандидатов для `--extended`: включает Phase-2 стратегии,
/// если они включены в активной политике службы (SetTestOverride допускает только
/// стратегии из `enabled_strategies`).
const EXTENDED_STRATEGY_ORDER: [&str; 10] = [
    "tls_multidisorder",
    "tls_fake_sni",
    "tls_fake_autottl",
    "tls_fake_badsum",
    "tls_fake_md5",
    "tls_hostfakesplit",
    "tls_seqovl_681",
    "tls_fake_ts_md5",
    "tls_split_wssize",
    "tls_split",
];

/// Результат одной попытки TCP+TLS подключения.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TlsAttemptOutcome {
    /// Сервер ответил корректным TLS ServerHello.
    Success { latency_ms: u64 },
    /// Попытка не удалась (таймаут, RST, закрытие соединения или TLS alert).
    Failed {
        latency_ms: Option<u64>,
        reason: String,
    },
}

/// Результат разрешения цели через системный DNS и DoH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetResolution {
    pub(crate) domain: String,
    pub(crate) dns_status: &'static str,
    pub(crate) system_addresses: Vec<String>,
    pub(crate) system_sinkhole: bool,
    pub(crate) system_error: Option<String>,
    pub(crate) doh_addresses: Vec<String>,
    pub(crate) doh_error: Option<String>,
    pub(crate) target_ip: Option<Ipv4Addr>,
}

/// Вердикт Stage 2 проверки TSPU 16KB-блока поверх WinHTTP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stage2Verdict {
    /// Успешный HTTP-ответ с чистым завершением чтения тела.
    Pass {
        bytes_read: usize,
        content_length: Option<u64>,
    },
    /// Чтение тела остановилось на локальном пределе `cap_bytes` (не является ни отказом, ни допуском к автоприменению).
    ReadLimitReached {
        bytes_read: usize,
        content_length: Option<u64>,
        cap_bytes: usize,
    },
    /// TCP RST / обрыв / таймаут чтения посреди тела до достижения Content-Length (или 24 КБ).
    Fail {
        bytes_read: usize,
        content_length: Option<u64>,
        reason: String,
    },
    /// WinHTTP/SChannel завершился до начала тела ответа (не является доказательством отказа).
    Inconclusive { reason: String },
}

/// Разбирает `https://host[/path]` на `(host, path)`.
#[must_use]
pub(crate) fn parse_https_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, path))
}

/// Классифицирует только полностью прочитанный успешный HTTP-ответ.
#[must_use]
pub(crate) fn classify_stage2_outcome(outcome: &HttpsBodyProbeOutcome) -> Stage2Verdict {
    match outcome {
        HttpsBodyProbeOutcome::Completed {
            status,
            bytes_read,
            content_length,
            reached_cap,
        } => {
            if !(200..300).contains(status) || matches!(*status, 204 | 206) || *bytes_read == 0 {
                return Stage2Verdict::Inconclusive {
                    reason: format!(
                        "нет подтверждённого HTTP-ответа: status={status}, bytes_read={bytes_read}"
                    ),
                };
            }
            if *reached_cap {
                return Stage2Verdict::ReadLimitReached {
                    bytes_read: *bytes_read,
                    content_length: *content_length,
                    cap_bytes: STAGE2_MAX_BODY_BYTES,
                };
            }
            if content_length.is_some_and(|length| length != *bytes_read as u64) {
                return Stage2Verdict::Fail {
                    bytes_read: *bytes_read,
                    content_length: *content_length,
                    reason: "тело не подтверждено полностью (длина меньше Content-Length)"
                        .to_owned(),
                };
            }
            Stage2Verdict::Pass {
                bytes_read: *bytes_read,
                content_length: *content_length,
            }
        }
        HttpsBodyProbeOutcome::PreBodyError { reason } => Stage2Verdict::Inconclusive {
            reason: reason.clone(),
        },
        HttpsBodyProbeOutcome::MidBodyError {
            status,
            bytes_read,
            content_length,
            reason,
        }
        | HttpsBodyProbeOutcome::MidBodyTimeout {
            status,
            bytes_read,
            content_length,
            reason,
        } => {
            if !(200..300).contains(status) || matches!(*status, 204 | 206) {
                Stage2Verdict::Inconclusive {
                    reason: format!("ошибка чтения HTTP status={status}: {reason}"),
                }
            } else {
                Stage2Verdict::Fail {
                    bytes_read: *bytes_read,
                    content_length: *content_length,
                    reason: reason.clone(),
                }
            }
        }
    }
}

/// Полнота подтверждения калибровки для одного сервиса или домена.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CalibrationCompleteness {
    /// Все обязательные глубокие проверки сервиса пройдены.
    Full,
    /// Часть проверок пройдена, но не все обязательные проверки подтверждены.
    Partial,
    /// Ни один кандидат не прошёл проверку.
    Failed,
    /// Сервис ответил напрямую (`direct 2/2`).
    Direct,
}

impl CalibrationCompleteness {
    /// Машиночитаемое имя статуса полноты.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Direct => "direct",
        }
    }

    /// Короткая русская метка статуса полноты.
    #[must_use]
    pub(crate) const fn label_ru(self) -> &'static str {
        match self {
            Self::Full => "полная",
            Self::Partial => "частичная",
            Self::Failed => "не пройдена",
            Self::Direct => "напрямую",
        }
    }
}

/// Результат одной глубокой подпробы (например `youtube-video-volume`, `discord-ws`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeepProbeResult {
    pub(crate) name: &'static str,
    pub(crate) host: String,
    pub(crate) ok: bool,
    pub(crate) required: bool,
    pub(crate) status: Option<u16>,
    pub(crate) bytes_read: Option<usize>,
    pub(crate) detail: String,
}

/// Кэш обнаруженного YouTube CDN-хоста (`rrX---sn-*.googlevideo.com`) на один прогон.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct YouTubeCdnCache {
    host: Option<String>,
    attempts: usize,
}

impl YouTubeCdnCache {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub(crate) fn discovered(&self) -> Option<&str> {
        self.host.as_deref()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn attempts(&self) -> usize {
        self.attempts
    }

    #[must_use]
    pub(crate) fn can_attempt_discovery(&self) -> bool {
        self.host.is_none() && self.attempts < YOUTUBE_CDN_MAX_DISCOVERY_ATTEMPTS
    }

    pub(crate) fn record_discovery_response(
        &mut self,
        location: Option<&str>,
        body: &[u8],
    ) -> Option<&str> {
        if self.host.is_some() {
            return self.host.as_deref();
        }
        if self.attempts >= YOUTUBE_CDN_MAX_DISCOVERY_ATTEMPTS {
            return None;
        }
        self.attempts += 1;
        if let Some(loc) = location {
            if let Some(found) = extract_youtube_cdn_host(loc) {
                self.host = Some(found);
                return self.host.as_deref();
            }
        }
        let body_text = String::from_utf8_lossy(body);
        if let Some(found) = extract_youtube_cdn_host(&body_text) {
            self.host = Some(found);
        }
        self.host.as_deref()
    }
}

/// Определяет, похож ли HTTP-ответ на страницу-заглушку о блокировке провайдера.
///
/// Возвращает `true`, если ключевые слова (`blocked`, `заблокирован`, `доступ ограничен`)
/// встречаются внутри `<title>...</title>` (независимо от размера страницы), либо в любом
/// месте тела для компактных ответов (`body.len() < 16_384`).
#[must_use]
pub(crate) fn looks_like_block_notice(body: &[u8]) -> bool {
    const KEYWORDS: [&str; 3] = ["blocked", "заблокирован", "доступ ограничен"];

    if let Some(title) = extract_html_title_bytes(body) {
        let title_lower = String::from_utf8_lossy(title).to_lowercase();
        if KEYWORDS.iter().any(|kw| title_lower.contains(kw)) {
            return true;
        }
    }

    if body.len() < BLOCK_NOTICE_SIZE_THRESHOLD {
        let lower = String::from_utf8_lossy(body).to_lowercase();
        return KEYWORDS.iter().any(|kw| lower.contains(kw));
    }
    false
}

/// Извлекает байты содержимого первого тега `<title ...>...</title>` без аллокации копии тела.
fn extract_html_title_bytes(body: &[u8]) -> Option<&[u8]> {
    const OPEN: &[u8] = b"<title";
    const CLOSE: &[u8] = b"</title>";
    let mut i = 0_usize;
    while i + OPEN.len() < body.len() {
        if body[i] == b'<'
            && body[i..i + OPEN.len()].eq_ignore_ascii_case(OPEN)
            && (body[i + OPEN.len()] == b'>' || body[i + OPEN.len()].is_ascii_whitespace())
        {
            let tag_end = body[i + OPEN.len()..].iter().position(|&b| b == b'>')?;
            let content_start = i + OPEN.len() + tag_end + 1;
            let rest = &body[content_start..];
            let mut j = 0_usize;
            while j + CLOSE.len() <= rest.len() {
                if rest[j] == b'<' && rest[j..j + CLOSE.len()].eq_ignore_ascii_case(CLOSE) {
                    return Some(&rest[..j]);
                }
                j += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Детерминированно извлекает первый YouTube CDN-хост вида
/// `rr[0-9]{1,3}---sn-[a-z0-9-]{1,47}[a-z0-9].googlevideo.com`,
/// ограниченный не-хостнейм символами (без regex).
#[must_use]
pub(crate) fn extract_youtube_cdn_host(text: &str) -> Option<String> {
    const SUFFIX: &str = ".googlevideo.com";
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        if bytes[i] == b'r'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'r'
            && (i == 0 || !is_hostname_char(bytes[i - 1]))
        {
            let mut j = i + 2;
            let digits_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - digits_start < 3 {
                j += 1;
            }
            let digits_len = j - digits_start;
            if (1..=3).contains(&digits_len) && bytes[j..].starts_with(b"---sn-") {
                let sn_start = j + 6;
                let mut k = sn_start;
                while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'-') {
                    k += 1;
                }
                let sn_len = k - sn_start;
                if (2..=48).contains(&sn_len)
                    && bytes[k - 1].is_ascii_alphanumeric()
                    && bytes[k..].starts_with(SUFFIX.as_bytes())
                {
                    let end = k + SUFFIX.len();
                    if end == bytes.len() || !is_hostname_char(bytes[end]) {
                        return Some(lower[i..end].to_owned());
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn is_hostname_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_'
}

/// Генерирует 16 случайных байт и кодирует их в Base64 для заголовка `Sec-WebSocket-Key`.
#[cfg(test)]
#[must_use]
pub(crate) fn generate_ws_key() -> String {
    let mut key = [0_u8; 16];
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u128(now_nanos);
    h1.write_u32(std::process::id());
    let v1 = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(v1 ^ 0x9e37_79b9_7f4a_7c15);
    h2.write_u128(now_nanos.rotate_left(17));
    let v2 = h2.finish();

    key[..8].copy_from_slice(&v1.to_le_bytes());
    key[8..].copy_from_slice(&v2.to_le_bytes());
    base64_encode(&key)
}

/// Вычисляет ожидаемое значение `Sec-WebSocket-Accept` по RFC 6455.
#[cfg(test)]
#[must_use]
pub(crate) fn compute_ws_accept(key: &str) -> String {
    let mut combined = String::with_capacity(key.len() + WS_GUID.len());
    combined.push_str(key);
    combined.push_str(WS_GUID);
    base64_encode(&sha1_digest(combined.as_bytes()))
}

/// Проверяет заголовки HTTP 101 Switching Protocols для WebSocket handshake (RFC 6455).
#[cfg(test)]
pub(crate) fn validate_ws_upgrade_response(
    key: &str,
    status: u16,
    upgrade: Option<&str>,
    connection: Option<&str>,
    accept: Option<&str>,
) -> Result<(), String> {
    if status != 101 {
        return Err(format!(
            "expected HTTP 101 Switching Protocols, got {status}"
        ));
    }
    let upgrade_ok = upgrade
        .map(str::trim)
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !upgrade_ok {
        return Err("missing or invalid Upgrade header (expected websocket)".to_owned());
    }
    let connection_ok = connection.is_some_and(|v| {
        v.split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    });
    if !connection_ok {
        return Err("missing or invalid Connection header (expected Upgrade)".to_owned());
    }
    let expected = compute_ws_accept(key);
    match accept.map(str::trim) {
        Some(actual) if actual == expected => Ok(()),
        Some(_) => Err("Sec-WebSocket-Accept mismatch".to_owned()),
        None => Err("missing Sec-WebSocket-Accept header".to_owned()),
    }
}

/// Выполняет WebSocket handshake (RFC 6455) поверх произвольного `Read + Write` потока.
#[cfg(test)]
pub(crate) fn probe_ws_over_stream<S: Read + Write>(
    host: &str,
    path: &str,
    key: &str,
    stream: &mut S,
) -> Result<(), String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|error| format!("websocket request write failed: {error}"))?;

    let mut raw = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        let read = stream
            .read(&mut buf)
            .map_err(|error| format!("websocket response read failed: {error}"))?;
        if read == 0 {
            return Err("connection closed before websocket headers completed".to_owned());
        }
        raw.extend_from_slice(&buf[..read]);
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if raw.len() > WS_MAX_HEADER_BYTES {
            return Err("websocket response headers exceeded limit".to_owned());
        }
    }

    let text = String::from_utf8_lossy(&raw);
    let head = text.split("\r\n\r\n").next().unwrap_or(&text);
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty websocket HTTP response".to_owned())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?;

    let mut upgrade: Option<String> = None;
    let mut connection: Option<String> = None;
    let mut accept: Option<String> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("upgrade") {
                upgrade = Some(value.to_owned());
            } else if name.eq_ignore_ascii_case("connection") {
                connection = Some(value.to_owned());
            } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
                accept = Some(value.to_owned());
            }
        }
    }

    validate_ws_upgrade_response(
        key,
        status,
        upgrade.as_deref(),
        connection.as_deref(),
        accept.as_deref(),
    )
}

/// Чистая реализация SHA-1 (FIPS 180-4 / RFC 3174) для RFC 6455 без внешних крейтов.
#[cfg(test)]
fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0_u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999_u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1_u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0_u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Стандартное Base64-кодирование (RFC 4648) с `=` padding.
#[cfg(test)]
fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Результат испытаний одной стратегии на целевом домене.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StrategyTrial {
    pub(crate) strategy: String,
    pub(crate) order_index: usize,
    pub(crate) initial_successes: usize,
    pub(crate) initial_attempts: usize,
    pub(crate) recheck_successes: usize,
    pub(crate) recheck_attempts: usize,
    pub(crate) latencies_ms: Vec<u64>,
    pub(crate) errors: Vec<String>,
    pub(crate) stage2_verdict: Option<Stage2Verdict>,
    pub(crate) deep_probes: Vec<DeepProbeResult>,
    pub(crate) baseline_trial: bool,
}

impl StrategyTrial {
    #[must_use]
    pub(crate) fn total_successes(&self) -> usize {
        self.initial_successes + self.recheck_successes
    }

    #[must_use]
    pub(crate) fn total_attempts(&self) -> usize {
        self.initial_attempts + self.recheck_attempts
    }

    #[must_use]
    pub(crate) fn median_latency_ms(&self) -> Option<u64> {
        median_u64(&self.latencies_ms)
    }

    fn tier(&self) -> u8 {
        if self.recheck_attempts > 0
            && self.initial_successes == self.initial_attempts
            && self.recheck_successes == self.recheck_attempts
        {
            0
        } else if self.recheck_attempts > 0 && self.recheck_successes > 0 {
            1
        } else if self.recheck_attempts == 0 && self.initial_successes > 0 {
            2
        } else {
            3
        }
    }
}

/// Итог калибровки одной цели (сервиса или домена).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TargetCalibration {
    pub(crate) service: Option<CalibrateService>,
    pub(crate) resolution: TargetResolution,
    pub(crate) direct_trial: Option<StrategyTrial>,
    pub(crate) direct_accessible: bool,
    pub(crate) strategy_trials: Vec<StrategyTrial>,
    pub(crate) stage2_url: Option<String>,
    pub(crate) stage2_schannel_inconclusive: bool,
    pub(crate) deep_probes: Vec<DeepProbeResult>,
    pub(crate) completeness: CalibrationCompleteness,
    pub(crate) winner: Option<String>,
    pub(crate) winner_median_ms: Option<u64>,
    pub(crate) note: String,
    pub(crate) current_configured: Option<String>,
}

/// Парный исход сравнения выбранной стратегии с текущей настроенной.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairedOutcome {
    /// Текущая стратегия не прошла, а выбранная прошла.
    Improved,
    /// И текущая, и выбранная стратегии прошли.
    KeptOk,
    /// Текущая стратегия прошла, а выбранный результат не прошёл (регрессия).
    Regressed,
    /// Ни текущая, ни выбранная стратегии не прошли.
    StillFailed,
    /// Цель доступна напрямую (`direct 2/2`).
    DirectOk,
    /// Нет базового прогона для парного сравнения (или цель пропущена до перебора).
    Skipped,
}

impl PairedOutcome {
    /// Машиночитаемый идентификатор парного исхода.
    #[must_use]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Improved => "improved",
            Self::KeptOk => "kept_ok",
            Self::Regressed => "regressed",
            Self::StillFailed => "still_failed",
            Self::DirectOk => "direct_ok",
            Self::Skipped => "skipped",
        }
    }
}

fn trial_passed_for_comparison(trial: &StrategyTrial) -> bool {
    match trial.stage2_verdict.as_ref() {
        Some(Stage2Verdict::Pass { .. }) => true,
        Some(
            Stage2Verdict::Fail { .. }
            | Stage2Verdict::ReadLimitReached { .. }
            | Stage2Verdict::Inconclusive { .. },
        ) => false,
        None => trial.recheck_attempts > 0 && trial.recheck_successes > 0,
    }
}

/// Классифицирует парный исход для одной цели без дополнительных сетевых запросов.
#[must_use]
pub(crate) fn classify_paired_outcome(target: &TargetCalibration) -> PairedOutcome {
    if target.direct_accessible {
        return PairedOutcome::DirectOk;
    }
    if target.resolution.target_ip.is_none() {
        return PairedOutcome::Skipped;
    }
    let Some(baseline) = target.strategy_trials.iter().find(|t| t.baseline_trial) else {
        return PairedOutcome::Skipped;
    };
    // Если базовая стратегия прошла первичный Stage 1, но не попала в топ-2 перепроверки
    // и не дошла до Stage 2, её нельзя честно считать ни провалившейся, ни прошедшей.
    if baseline.recheck_attempts == 0
        && baseline.stage2_verdict.is_none()
        && baseline.initial_successes > 0
    {
        return PairedOutcome::Skipped;
    }
    let baseline_ok = trial_passed_for_comparison(baseline);
    // Сравниваем baseline и winner на одном уровне проверки (recheck + Stage 2);
    // неполнота глубоких проверок (Partial) ограничивается отдельно через --allow-partial.
    let winner_ok = target
        .winner
        .as_deref()
        .and_then(|winner| target.strategy_trials.iter().find(|t| t.strategy == winner))
        .is_some_and(trial_passed_for_comparison);
    match (baseline_ok, winner_ok) {
        (false, true) => PairedOutcome::Improved,
        (true, true) => PairedOutcome::KeptOk,
        (true, false) => PairedOutcome::Regressed,
        (false, false) => PairedOutcome::StillFailed,
    }
}

/// Результат проверки контрольного домена (`example.com`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ControlCheck {
    pub(crate) domain: String,
    pub(crate) ok: bool,
    pub(crate) target_ip: Option<Ipv4Addr>,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) detail: String,
}

/// Порт сетевого DNS/DoH-разрешения и TCP+TLS проб.
pub(crate) trait CalibrateProber {
    /// Разрешает цель через системный DNS и DoH, выбирая IPv4 для пробы.
    fn resolve_target(&mut self, domain: &str) -> TargetResolution;
    /// Выполняет одну свежую TCP+TLS попытку к `ip:443` с SNI `domain`.
    fn probe_tls(&mut self, domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome;
    /// Выполняет ограниченную HTTPS GET-пробу тела ответа (Stage 2) через WinHTTP.
    fn probe_stage2(
        &mut self,
        host: &str,
        path: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> HttpsBodyProbeOutcome;
    /// Выполняет ограниченную HTTPS GET-пробу с телом ответа и опциональным заголовком `Host`.
    fn probe_http_response(
        &mut self,
        sni_host: &str,
        _host_header_override: Option<&str>,
        path: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> HttpsResponseOutcome {
        match self.probe_stage2(sni_host, path, timeout, max_bytes) {
            HttpsBodyProbeOutcome::Completed {
                status,
                bytes_read,
                content_length,
                reached_cap,
            } => HttpsResponseOutcome::Completed {
                status,
                body: vec![0_u8; bytes_read],
                content_length,
                reached_cap,
                location: None,
            },
            HttpsBodyProbeOutcome::PreBodyError { reason } => {
                HttpsResponseOutcome::PreBodyError { reason }
            }
            HttpsBodyProbeOutcome::MidBodyError {
                status,
                bytes_read,
                content_length,
                reason,
            } => HttpsResponseOutcome::MidBodyError {
                status,
                bytes_read,
                content_length,
                reason,
            },
            HttpsBodyProbeOutcome::MidBodyTimeout {
                status,
                bytes_read,
                content_length,
                reason,
            } => HttpsResponseOutcome::MidBodyTimeout {
                status,
                bytes_read,
                content_length,
                reason,
            },
        }
    }
    /// Выполняет RFC 6455 WebSocket upgrade handshake поверх TLS.
    fn probe_ws_upgrade(
        &mut self,
        host: &str,
        path: &str,
        timeout: Duration,
    ) -> Result<WsUpgradeResponse, DohError> {
        let _ = (host, path, timeout);
        Err(DohError::WinHttp {
            operation: "probe_ws_upgrade",
            code: 0,
        })
    }
}

pub(super) struct SystemProber;

impl CalibrateProber for SystemProber {
    fn resolve_target(&mut self, domain: &str) -> TargetResolution {
        resolve_target_dns_and_doh(domain)
    }

    fn probe_tls(&mut self, domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome {
        probe_tls_direct(domain, ip, timeout)
    }

    fn probe_stage2(
        &mut self,
        host: &str,
        path: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> HttpsBodyProbeOutcome {
        doh::probe_https_body(host, path, timeout, max_bytes)
    }

    fn probe_http_response(
        &mut self,
        sni_host: &str,
        host_header_override: Option<&str>,
        path: &str,
        timeout: Duration,
        max_bytes: usize,
    ) -> HttpsResponseOutcome {
        doh::probe_https_response(sni_host, host_header_override, path, timeout, max_bytes)
    }

    fn probe_ws_upgrade(
        &mut self,
        host: &str,
        path: &str,
        timeout: Duration,
    ) -> Result<WsUpgradeResponse, DohError> {
        doh::probe_https_websocket_upgrade(host, path, timeout)
    }
}

/// Упорядочивает активные TLS-стратегии в каноническом порядке калибровки.
#[must_use]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn order_candidate_strategies(enabled: &[String]) -> Vec<String> {
    order_candidate_strategies_with_extended(enabled, false)
}

/// Упорядочивает активные TLS-стратегии с учётом флага `--extended`.
///
/// Ограничение контракта `SetTestOverride` в `adpi-win`/`adpi-service`:
/// служба отклоняет стратегии с `enabled = false` (`strategy '...' is not
/// enabled in the active runtime policy`), поэтому `--extended` проверяет
/// только стратегии из `enabled`, отдавая приоритет расширенному пулу Phase-2.
#[must_use]
pub(crate) fn order_candidate_strategies_with_extended(
    enabled: &[String],
    extended: bool,
) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut seen = BTreeSet::new();

    let order: &[&str] = if extended {
        &EXTENDED_STRATEGY_ORDER
    } else {
        &PREFERRED_STRATEGY_ORDER
    };

    for preferred in order {
        if enabled.iter().any(|item| item == preferred) && seen.insert((*preferred).to_owned()) {
            ordered.push((*preferred).to_owned());
        }
    }

    for item in enabled {
        if item != "direct" && item.starts_with("tls_") && seen.insert(item.clone()) {
            ordered.push(item.clone());
        }
    }

    ordered
}

pub(super) fn check_control_domain(prober: &mut dyn CalibrateProber) -> ControlCheck {
    let resolution = prober.resolve_target(CONTROL_DOMAIN);
    let Some(ip) = resolution.target_ip else {
        let detail = resolution
            .doh_error
            .or(resolution.system_error)
            .unwrap_or_else(|| format!("DNS={}", resolution.dns_status));
        return ControlCheck {
            domain: CONTROL_DOMAIN.to_owned(),
            ok: false,
            target_ip: None,
            latency_ms: None,
            detail,
        };
    };

    let mut last_error = String::new();
    for _ in 0..ATTEMPTS_PER_PHASE {
        match prober.probe_tls(CONTROL_DOMAIN, ip, ATTEMPT_TIMEOUT) {
            TlsAttemptOutcome::Success { latency_ms } => {
                return ControlCheck {
                    domain: CONTROL_DOMAIN.to_owned(),
                    ok: true,
                    target_ip: Some(ip),
                    latency_ms: Some(latency_ms),
                    detail: "ok".to_owned(),
                };
            }
            TlsAttemptOutcome::Failed { reason, .. } => {
                last_error = reason;
            }
        }
    }

    ControlCheck {
        domain: CONTROL_DOMAIN.to_owned(),
        ok: false,
        target_ip: Some(ip),
        latency_ms: None,
        detail: if last_error.is_empty() {
            "TLS/TCP probe failed".to_owned()
        } else {
            last_error
        },
    }
}

#[cfg(test)]
pub(super) fn calibrate_one_domain(
    service: Option<CalibrateService>,
    domain: &str,
    stage2_url: Option<&str>,
    candidates: &[String],
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<TargetCalibration, CliFailure> {
    let mut cache = YouTubeCdnCache::new();
    calibrate_one_domain_with_cache(
        service, domain, stage2_url, None, candidates, &mut cache, ipc, prober,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn calibrate_one_domain_with_cache(
    service: Option<CalibrateService>,
    domain: &str,
    stage2_url: Option<&str>,
    current_configured: Option<&str>,
    candidates: &[String],
    cdn_cache: &mut YouTubeCdnCache,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<TargetCalibration, CliFailure> {
    let current_configured_owned = current_configured.map(ToOwned::to_owned);
    let resolution = prober.resolve_target(domain);
    let Some(target_ip) = resolution.target_ip else {
        let note = if resolution.dns_status == "doh_nxdomain" {
            "домен не существует по DoH (NXDOMAIN)".to_owned()
        } else {
            "не удалось получить IPv4-адрес для подключения".to_owned()
        };
        return Ok(TargetCalibration {
            service,
            resolution,
            direct_trial: None,
            direct_accessible: false,
            strategy_trials: Vec::new(),
            stage2_url: stage2_url.map(ToOwned::to_owned),
            stage2_schannel_inconclusive: false,
            deep_probes: Vec::new(),
            completeness: CalibrationCompleteness::Failed,
            winner: None,
            winner_median_ms: None,
            note,
            current_configured: current_configured_owned,
        });
    };

    // 1. Baseline "direct" (2 попытки под OverrideGuard).
    let direct_trial = run_strategy_phase(
        domain,
        target_ip,
        "direct",
        0,
        ATTEMPTS_PER_PHASE,
        ipc,
        prober,
    )?;

    if direct_trial.initial_successes == direct_trial.initial_attempts {
        let median = direct_trial.median_latency_ms();
        return Ok(TargetCalibration {
            service,
            resolution,
            direct_trial: Some(direct_trial),
            direct_accessible: true,
            strategy_trials: Vec::new(),
            stage2_url: stage2_url.map(ToOwned::to_owned),
            stage2_schannel_inconclusive: false,
            deep_probes: Vec::new(),
            completeness: CalibrationCompleteness::Direct,
            winner: Some("direct".to_owned()),
            winner_median_ms: median,
            note:
                "наблюдался ServerHello напрямую (direct 2/2); доступность приложения не проверена"
                    .to_owned(),
            current_configured: current_configured_owned,
        });
    }

    if candidates.is_empty() {
        return Ok(TargetCalibration {
            service,
            resolution,
            direct_trial: Some(direct_trial),
            direct_accessible: false,
            strategy_trials: Vec::new(),
            stage2_url: stage2_url.map(ToOwned::to_owned),
            stage2_schannel_inconclusive: false,
            deep_probes: Vec::new(),
            completeness: CalibrationCompleteness::Failed,
            winner: None,
            winner_median_ms: None,
            note: "нет активных TLS-стратегий для перебора".to_owned(),
            current_configured: current_configured_owned,
        });
    }

    // 2. Первичный перебор всех активных стратегий (2 попытки на каждую).
    let mut trials = Vec::with_capacity(candidates.len());
    for (order_index, strategy) in candidates.iter().enumerate() {
        let mut trial = run_strategy_phase(
            domain,
            target_ip,
            strategy,
            order_index,
            ATTEMPTS_PER_PHASE,
            ipc,
            prober,
        )?;
        trial.baseline_trial = current_configured == Some(strategy.as_str());
        trials.push(trial);
    }

    // 3. Повторная перепроверка топ-2 лидеров (2/2 попытки) для отсечения случайных флуктуаций.
    let mut recheck_indices: Vec<usize> = trials
        .iter()
        .enumerate()
        .filter(|(_, trial)| trial.initial_successes > 0)
        .map(|(index, _)| index)
        .collect();
    recheck_indices.sort_by_key(|&idx| {
        let trial = &trials[idx];
        (
            Reverse(trial.initial_successes),
            trial.median_latency_ms().unwrap_or(u64::MAX),
            trial.order_index,
        )
    });
    recheck_indices.truncate(TOP_RECHECK_COUNT);

    for idx in recheck_indices {
        let strategy = trials[idx].strategy.clone();
        let recheck = run_recheck_phase(
            domain,
            target_ip,
            &strategy,
            ATTEMPTS_PER_PHASE,
            ipc,
            prober,
        )?;
        trials[idx].recheck_successes = recheck.0;
        trials[idx].recheck_attempts = ATTEMPTS_PER_PHASE;
        trials[idx].latencies_ms.extend(recheck.1);
        trials[idx].errors.extend(recheck.2);
    }

    // 4. Финальное ранжирование Stage 1 по надёжности (первичный + перепроверка) и медианной задержке.
    rank_trials(&mut trials);

    let stage1_winner_idx = trials
        .iter()
        .position(|trial| trial.recheck_attempts > 0 && trial.recheck_successes > 0);

    // 5. Stage 2 проверка TSPU 16KB-блока на топ-кандидатах, если задан проверенный HTTPS URL.
    let stage2_target = stage2_url.and_then(parse_https_url);
    let mut stage2_tested_indices = Vec::new();
    if let Some((stage2_host, stage2_path)) = stage2_target {
        let candidates_for_stage2: Vec<usize> = trials
            .iter()
            .enumerate()
            .filter(|(_, trial)| trial.recheck_attempts > 0 && trial.recheck_successes > 0)
            .map(|(idx, _)| idx)
            .collect();
        for idx in candidates_for_stage2 {
            let strategy = trials[idx].strategy.clone();
            let verdict = run_stage2_phase(stage2_host, stage2_path, &strategy, ipc, prober)?;
            trials[idx].stage2_verdict = Some(verdict);
            stage2_tested_indices.push(idx);
        }
    }

    let mut stage2_schannel_inconclusive = false;
    let (winner, winner_median_ms, note) = if stage2_tested_indices.is_empty() {
        match stage1_winner_idx.map(|idx| &trials[idx]) {
            Some(best) => (
                Some(best.strategy.clone()),
                best.median_latency_ms(),
                format!(
                    "наблюдение TLS {} ({}/{} удачно)",
                    best.strategy,
                    best.total_successes(),
                    best.total_attempts()
                ),
            ),
            None => (
                None,
                None,
                "рабочая стратегия не найдена (0 стабильных проходов) — не изменяйте domains.toml"
                    .to_owned(),
            ),
        }
    } else if let Some(&best_idx) = stage2_tested_indices
        .iter()
        .find(|&&idx| matches!(trials[idx].stage2_verdict, Some(Stage2Verdict::Pass { .. })))
    {
        let best = &trials[best_idx];
        (
            Some(best.strategy.clone()),
            best.median_latency_ms(),
            format!(
                "наблюдение TLS {} ({}/{} удачно, HTTP Stage 2 ok)",
                best.strategy,
                best.total_successes(),
                best.total_attempts()
            ),
        )
    } else if stage2_tested_indices.iter().all(|&idx| {
        matches!(
            trials[idx].stage2_verdict,
            Some(Stage2Verdict::Inconclusive { .. })
        )
    }) {
        stage2_schannel_inconclusive = true;
        match stage1_winner_idx.map(|idx| &trials[idx]) {
            Some(best) => (
                Some(best.strategy.clone()),
                best.median_latency_ms(),
                format!(
                    "наблюдение TLS {} ({}/{} удачно; stage2_schannel_inconclusive)",
                    best.strategy,
                    best.total_successes(),
                    best.total_attempts()
                ),
            ),
            None => (
                None,
                None,
                "рабочая стратегия не найдена (0 стабильных проходов) — не изменяйте domains.toml"
                    .to_owned(),
            ),
        }
    } else {
        let has_inconclusive = stage2_tested_indices.iter().any(|&idx| {
            matches!(
                trials[idx].stage2_verdict,
                Some(Stage2Verdict::Inconclusive { .. })
            )
        });
        let has_read_limit = stage2_tested_indices.iter().any(|&idx| {
            matches!(
                trials[idx].stage2_verdict,
                Some(Stage2Verdict::ReadLimitReached { .. })
            )
        });
        let note = if has_read_limit {
            "кандидаты не прошли Stage 2 (достигнут локальный предел чтения 24 КБ — не допускается к автоприменению) — не изменяйте domains.toml"
        } else if has_inconclusive {
            "кандидаты не прошли Stage 2 (часть отклонена по обрыву/таймауту тела, часть inconclusive) — не изменяйте domains.toml"
        } else {
            "кандидаты отклонены Stage 2 (обрыв/таймаут тела до Content-Length / 24 КБ) — не изменяйте domains.toml"
        };
        (None, None, note.to_owned())
    };

    // 6. Глубокие проверки v2 для победителя Stage 1/2 (YouTube/Discord/Roblox/X).
    let mut deep_probes = Vec::new();
    let mut completeness = if stage2_schannel_inconclusive {
        CalibrationCompleteness::Partial
    } else if winner.is_some() {
        CalibrationCompleteness::Full
    } else {
        CalibrationCompleteness::Failed
    };
    if let Some(winner_name) = winner.as_deref() {
        if let Some(svc) = service {
            let winner_idx = trials.iter().position(|t| t.strategy == winner_name);
            let results = run_service_deep_probes(svc, winner_name, cdn_cache, ipc, prober)?;
            if !results.is_empty() {
                completeness = compute_completeness(&results);
                if stage2_schannel_inconclusive && completeness == CalibrationCompleteness::Full {
                    completeness = CalibrationCompleteness::Partial;
                }
                if let Some(idx) = winner_idx {
                    trials[idx].deep_probes = results.clone();
                }
                deep_probes = results;
            }
        }
    }

    Ok(TargetCalibration {
        service,
        resolution,
        direct_trial: Some(direct_trial),
        direct_accessible: false,
        strategy_trials: trials,
        stage2_url: stage2_url.map(ToOwned::to_owned),
        stage2_schannel_inconclusive,
        deep_probes,
        completeness,
        winner,
        winner_median_ms,
        note,
        current_configured: current_configured_owned,
    })
}

/// Вычисляет полноту калибровки по списку глубоких проверок.
#[must_use]
pub(crate) fn compute_completeness(deep_probes: &[DeepProbeResult]) -> CalibrationCompleteness {
    let required: Vec<_> = deep_probes.iter().filter(|p| p.required).collect();
    if required.is_empty() {
        return if deep_probes.iter().all(|p| p.ok) {
            CalibrationCompleteness::Full
        } else {
            CalibrationCompleteness::Partial
        };
    }
    let passed = required.iter().filter(|p| p.ok).count();
    if passed == required.len() {
        CalibrationCompleteness::Full
    } else if passed > 0 {
        CalibrationCompleteness::Partial
    } else {
        CalibrationCompleteness::Failed
    }
}

/// Выполняет глубокие подпробы v2 для конкретного сервиса под `OverrideGuard`.
pub(crate) fn run_service_deep_probes(
    service: CalibrateService,
    strategy: &str,
    cdn_cache: &mut YouTubeCdnCache,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<Vec<DeepProbeResult>, CliFailure> {
    match service {
        CalibrateService::YouTube => run_youtube_deep_probes(strategy, cdn_cache, ipc, prober),
        CalibrateService::Discord => run_discord_deep_probes(strategy, ipc, prober),
        CalibrateService::Roblox | CalibrateService::X | CalibrateService::All => Ok(Vec::new()),
    }
}

/// Выполняет глубокие пробы YouTube: `youtube-video-volume` (SNI `redirector.googlevideo.com` +
/// `Host: www.youtube.com`, cap 1.5 MiB) и опционально `youtube-cdn-204` при найденном CDN-хосте.
pub(crate) fn run_youtube_deep_probes(
    strategy: &str,
    cdn_cache: &mut YouTubeCdnCache,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<Vec<DeepProbeResult>, CliFailure> {
    let mut results = Vec::new();

    // Screen/discovery на redirector.googlevideo.com (до 3 попыток на sweep).
    if cdn_cache.can_attempt_discovery() {
        let _guard = OverrideGuard::activate(
            ipc,
            "redirector.googlevideo.com",
            strategy,
            TEST_OVERRIDE_TTL_SECS,
        )?;
        let resp = prober.probe_http_response(
            "redirector.googlevideo.com",
            None,
            "/",
            STAGE2_TIMEOUT,
            STAGE2_MAX_BODY_BYTES,
        );
        if let HttpsResponseOutcome::Completed { body, location, .. } = &resp {
            cdn_cache.record_discovery_response(location.as_deref(), body);
        } else {
            cdn_cache.record_discovery_response(None, &[]);
        }
    }

    // Обязательная объёмная проба: SNI redirector.googlevideo.com + Host: www.youtube.com.
    let volume_outcome = {
        let _guard = OverrideGuard::activate(
            ipc,
            "redirector.googlevideo.com",
            strategy,
            TEST_OVERRIDE_TTL_SECS,
        )?;
        prober.probe_http_response(
            "redirector.googlevideo.com",
            Some("www.youtube.com"),
            "/",
            DEEP_PROBE_TIMEOUT,
            YOUTUBE_VOLUME_MAX_BODY_BYTES,
        )
    };
    if let HttpsResponseOutcome::Completed { body, location, .. } = &volume_outcome {
        if cdn_cache.discovered().is_none() {
            cdn_cache.record_discovery_response(location.as_deref(), body);
        }
    }
    results.push(evaluate_youtube_volume_response(&volume_outcome));

    // Дополнительная проба CDN /generate_24 -> HTTP 204, если CDN-хост был обнаружен.
    if let Some(cdn_host) = cdn_cache.discovered().map(ToOwned::to_owned) {
        let cdn_outcome = {
            let _guard = OverrideGuard::activate(ipc, &cdn_host, strategy, TEST_OVERRIDE_TTL_SECS)?;
            prober.probe_http_response(
                &cdn_host,
                None,
                "/generate_24",
                STAGE2_TIMEOUT,
                YOUTUBE_CDN_204_MAX_BODY_BYTES,
            )
        };
        results.push(evaluate_youtube_cdn_204_response(&cdn_host, &cdn_outcome));
    }

    Ok(results)
}

/// Оценивает результат `youtube-video-volume`.
#[must_use]
pub(crate) fn evaluate_youtube_volume_response(outcome: &HttpsResponseOutcome) -> DeepProbeResult {
    match outcome {
        HttpsResponseOutcome::Completed {
            status,
            body,
            content_length,
            reached_cap,
            ..
        } => {
            if !(200..300).contains(status) {
                return DeepProbeResult {
                    name: "youtube-video-volume",
                    host: "redirector.googlevideo.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(body.len()),
                    detail: format!("неожиданный HTTP статус {status}"),
                };
            }
            if body.is_empty() {
                return DeepProbeResult {
                    name: "youtube-video-volume",
                    host: "redirector.googlevideo.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(0),
                    detail: "пустое тело ответа (0 байт)".to_owned(),
                };
            }
            if looks_like_block_notice(body) {
                return DeepProbeResult {
                    name: "youtube-video-volume",
                    host: "redirector.googlevideo.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(body.len()),
                    detail: "ответ похож на заглушку блокировки провайдера".to_owned(),
                };
            }
            match content_length {
                Some(expected) => {
                    if !*reached_cap && body.len() as u64 != *expected {
                        return DeepProbeResult {
                            name: "youtube-video-volume",
                            host: "redirector.googlevideo.com".to_owned(),
                            ok: false,
                            required: true,
                            status: Some(*status),
                            bytes_read: Some(body.len()),
                            detail: format!(
                                "тело оборвано: прочитано {} из {expected} байт",
                                body.len()
                            ),
                        };
                    }
                }
                None => {
                    if body.len() < BLOCK_NOTICE_SIZE_THRESHOLD {
                        return DeepProbeResult {
                            name: "youtube-video-volume",
                            host: "redirector.googlevideo.com".to_owned(),
                            ok: false,
                            required: true,
                            status: Some(*status),
                            bytes_read: Some(body.len()),
                            detail: format!(
                                "без Content-Length получено слишком мало данных ({} байт < {BLOCK_NOTICE_SIZE_THRESHOLD})",
                                body.len()
                            ),
                        };
                    }
                }
            }
            DeepProbeResult {
                name: "youtube-video-volume",
                host: "redirector.googlevideo.com".to_owned(),
                ok: true,
                required: true,
                status: Some(*status),
                bytes_read: Some(body.len()),
                detail: format!("ok ({} байт)", body.len()),
            }
        }
        HttpsResponseOutcome::PreBodyError { reason } => DeepProbeResult {
            name: "youtube-video-volume",
            host: "redirector.googlevideo.com".to_owned(),
            ok: false,
            required: true,
            status: None,
            bytes_read: Some(0),
            detail: format!("ошибка до начала тела: {reason}"),
        },
        HttpsResponseOutcome::MidBodyError {
            status,
            bytes_read,
            reason,
            ..
        }
        | HttpsResponseOutcome::MidBodyTimeout {
            status,
            bytes_read,
            reason,
            ..
        } => DeepProbeResult {
            name: "youtube-video-volume",
            host: "redirector.googlevideo.com".to_owned(),
            ok: false,
            required: true,
            status: Some(*status),
            bytes_read: Some(*bytes_read),
            detail: format!("обрыв/таймаут тела на {bytes_read} байт: {reason}"),
        },
    }
}

/// Оценивает результат `youtube-cdn-204`.
#[must_use]
pub(crate) fn evaluate_youtube_cdn_204_response(
    cdn_host: &str,
    outcome: &HttpsResponseOutcome,
) -> DeepProbeResult {
    match outcome {
        HttpsResponseOutcome::Completed { status: 204, .. } => DeepProbeResult {
            name: "youtube-cdn-204",
            host: cdn_host.to_owned(),
            ok: true,
            required: true,
            status: Some(204),
            bytes_read: Some(0),
            detail: "ok (HTTP 204)".to_owned(),
        },
        HttpsResponseOutcome::Completed { status, body, .. } => DeepProbeResult {
            name: "youtube-cdn-204",
            host: cdn_host.to_owned(),
            ok: false,
            required: true,
            status: Some(*status),
            bytes_read: Some(body.len()),
            detail: format!("ожидался HTTP 204, получен {status}"),
        },
        HttpsResponseOutcome::PreBodyError { reason } => DeepProbeResult {
            name: "youtube-cdn-204",
            host: cdn_host.to_owned(),
            ok: false,
            required: true,
            status: None,
            bytes_read: Some(0),
            detail: format!("ошибка до ответа: {reason}"),
        },
        HttpsResponseOutcome::MidBodyError {
            status,
            bytes_read,
            reason,
            ..
        }
        | HttpsResponseOutcome::MidBodyTimeout {
            status,
            bytes_read,
            reason,
            ..
        } => DeepProbeResult {
            name: "youtube-cdn-204",
            host: cdn_host.to_owned(),
            ok: false,
            required: true,
            status: Some(*status),
            bytes_read: Some(*bytes_read),
            detail: format!("ошибка чтения: {reason}"),
        },
    }
}

/// Выполняет глубокие пробы Discord: `discord-app` (`GLOBAL_ENV`), `discord-cdn` (PNG magic) и
/// `discord-ws` (RFC 6455 upgrade на `gateway.discord.gg:443`).
pub(crate) fn run_discord_deep_probes(
    strategy: &str,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<Vec<DeepProbeResult>, CliFailure> {
    let mut results = Vec::new();

    // 1. discord-app
    let app_outcome = {
        let _guard = OverrideGuard::activate(ipc, "discord.com", strategy, TEST_OVERRIDE_TTL_SECS)?;
        prober.probe_http_response(
            "discord.com",
            None,
            "/app",
            DEEP_PROBE_TIMEOUT,
            DISCORD_APP_MAX_BODY_BYTES,
        )
    };
    results.push(evaluate_discord_app_response(&app_outcome));

    // 2. discord-cdn
    let cdn_outcome = {
        let _guard =
            OverrideGuard::activate(ipc, "cdn.discordapp.com", strategy, TEST_OVERRIDE_TTL_SECS)?;
        prober.probe_http_response(
            "cdn.discordapp.com",
            None,
            "/embed/avatars/0.png",
            STAGE2_TIMEOUT,
            DISCORD_CDN_MAX_BODY_BYTES,
        )
    };
    results.push(evaluate_discord_cdn_response(&cdn_outcome));

    // 3. discord-ws (native WinHTTP WebSocket upgrade ownership)
    let ws_outcome = {
        let _guard =
            OverrideGuard::activate(ipc, "gateway.discord.gg", strategy, TEST_OVERRIDE_TTL_SECS)?;
        prober.probe_ws_upgrade("gateway.discord.gg", "/?v=10&encoding=json", STAGE2_TIMEOUT)
    };
    let ws_result = match ws_outcome {
        Ok(resp) if resp.status == 101 && resp.completed => DeepProbeResult {
            name: "discord-ws",
            host: "gateway.discord.gg".to_owned(),
            ok: true,
            required: true,
            status: Some(resp.status),
            bytes_read: None,
            detail: "ok (HTTP 101 Switching Protocols)".to_owned(),
        },
        Ok(resp) => DeepProbeResult {
            name: "discord-ws",
            host: "gateway.discord.gg".to_owned(),
            ok: false,
            required: true,
            status: Some(resp.status),
            bytes_read: None,
            detail: if resp.status != 101 {
                format!("expected HTTP 101 Switching Protocols, got {}", resp.status)
            } else {
                "WinHTTP did not complete WebSocket upgrade".to_owned()
            },
        },
        Err(error) => DeepProbeResult {
            name: "discord-ws",
            host: "gateway.discord.gg".to_owned(),
            ok: false,
            required: true,
            status: None,
            bytes_read: None,
            detail: error.to_string(),
        },
    };
    results.push(ws_result);

    Ok(results)
}

/// Оценивает результат `discord-app` (HTTP 2xx, `!looks_like_block_notice`, содержит `GLOBAL_ENV`).
#[must_use]
pub(crate) fn evaluate_discord_app_response(outcome: &HttpsResponseOutcome) -> DeepProbeResult {
    match outcome {
        HttpsResponseOutcome::Completed { status, body, .. } => {
            if !(200..300).contains(status) {
                return DeepProbeResult {
                    name: "discord-app",
                    host: "discord.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(body.len()),
                    detail: format!("неожиданный HTTP статус {status}"),
                };
            }
            if looks_like_block_notice(body) {
                return DeepProbeResult {
                    name: "discord-app",
                    host: "discord.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(body.len()),
                    detail: "ответ похож на заглушку блокировки провайдера".to_owned(),
                };
            }
            if !body
                .windows(b"GLOBAL_ENV".len())
                .any(|w| w == b"GLOBAL_ENV")
            {
                return DeepProbeResult {
                    name: "discord-app",
                    host: "discord.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(body.len()),
                    detail: "в ответе /app отсутствует маркер GLOBAL_ENV".to_owned(),
                };
            }
            DeepProbeResult {
                name: "discord-app",
                host: "discord.com".to_owned(),
                ok: true,
                required: true,
                status: Some(*status),
                bytes_read: Some(body.len()),
                detail: format!("ok ({} байт, GLOBAL_ENV найден)", body.len()),
            }
        }
        HttpsResponseOutcome::PreBodyError { reason } => DeepProbeResult {
            name: "discord-app",
            host: "discord.com".to_owned(),
            ok: false,
            required: true,
            status: None,
            bytes_read: Some(0),
            detail: format!("ошибка до начала тела: {reason}"),
        },
        HttpsResponseOutcome::MidBodyError {
            status,
            bytes_read,
            reason,
            ..
        }
        | HttpsResponseOutcome::MidBodyTimeout {
            status,
            bytes_read,
            reason,
            ..
        } => DeepProbeResult {
            name: "discord-app",
            host: "discord.com".to_owned(),
            ok: false,
            required: true,
            status: Some(*status),
            bytes_read: Some(*bytes_read),
            detail: format!("обрыв/таймаут тела: {reason}"),
        },
    }
}

/// Оценивает результат `discord-cdn` (HTTP 200 и валидный PNG magic header).
#[must_use]
pub(crate) fn evaluate_discord_cdn_response(outcome: &HttpsResponseOutcome) -> DeepProbeResult {
    match outcome {
        HttpsResponseOutcome::Completed { status, body, .. } => {
            if *status != 200 {
                return DeepProbeResult {
                    name: "discord-cdn",
                    host: "cdn.discordapp.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(body.len()),
                    detail: format!("ожидался HTTP 200, получен {status}"),
                };
            }
            if !body.starts_with(&PNG_MAGIC) {
                return DeepProbeResult {
                    name: "discord-cdn",
                    host: "cdn.discordapp.com".to_owned(),
                    ok: false,
                    required: true,
                    status: Some(*status),
                    bytes_read: Some(body.len()),
                    detail: "ответ не содержит PNG magic header".to_owned(),
                };
            }
            DeepProbeResult {
                name: "discord-cdn",
                host: "cdn.discordapp.com".to_owned(),
                ok: true,
                required: true,
                status: Some(*status),
                bytes_read: Some(body.len()),
                detail: format!("ok ({} байт, PNG)", body.len()),
            }
        }
        HttpsResponseOutcome::PreBodyError { reason } => DeepProbeResult {
            name: "discord-cdn",
            host: "cdn.discordapp.com".to_owned(),
            ok: false,
            required: true,
            status: None,
            bytes_read: Some(0),
            detail: format!("ошибка до начала тела: {reason}"),
        },
        HttpsResponseOutcome::MidBodyError {
            status,
            bytes_read,
            reason,
            ..
        }
        | HttpsResponseOutcome::MidBodyTimeout {
            status,
            bytes_read,
            reason,
            ..
        } => DeepProbeResult {
            name: "discord-cdn",
            host: "cdn.discordapp.com".to_owned(),
            ok: false,
            required: true,
            status: Some(*status),
            bytes_read: Some(*bytes_read),
            detail: format!("обрыв/таймаут тела: {reason}"),
        },
    }
}

fn run_stage2_phase(
    stage2_host: &str,
    stage2_path: &str,
    strategy: &str,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<Stage2Verdict, CliFailure> {
    // Carbon Minor 2: SetTestOverride обязан таргетировать точный хост Stage 2 URL.
    let _guard = OverrideGuard::activate(ipc, stage2_host, strategy, TEST_OVERRIDE_TTL_SECS)?;
    let outcome = prober.probe_stage2(
        stage2_host,
        stage2_path,
        STAGE2_TIMEOUT,
        STAGE2_MAX_BODY_BYTES,
    );
    Ok(classify_stage2_outcome(&outcome))
}

fn run_strategy_phase(
    domain: &str,
    target_ip: Ipv4Addr,
    strategy: &str,
    order_index: usize,
    attempts: usize,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<StrategyTrial, CliFailure> {
    let _guard = OverrideGuard::activate(ipc, domain, strategy, TEST_OVERRIDE_TTL_SECS)?;
    let mut successes = 0_usize;
    let mut latencies_ms = Vec::new();
    let mut errors = Vec::new();

    for _ in 0..attempts {
        match prober.probe_tls(domain, target_ip, ATTEMPT_TIMEOUT) {
            TlsAttemptOutcome::Success { latency_ms } => {
                successes += 1;
                latencies_ms.push(latency_ms);
            }
            TlsAttemptOutcome::Failed { reason, .. } => {
                errors.push(reason);
            }
        }
    }

    Ok(StrategyTrial {
        strategy: strategy.to_owned(),
        order_index,
        initial_successes: successes,
        initial_attempts: attempts,
        recheck_successes: 0,
        recheck_attempts: 0,
        latencies_ms,
        errors,
        stage2_verdict: None,
        deep_probes: Vec::new(),
        baseline_trial: false,
    })
}

fn run_recheck_phase(
    domain: &str,
    target_ip: Ipv4Addr,
    strategy: &str,
    attempts: usize,
    ipc: &mut dyn CalibrateIpc,
    prober: &mut dyn CalibrateProber,
) -> Result<(usize, Vec<u64>, Vec<String>), CliFailure> {
    let _guard = OverrideGuard::activate(ipc, domain, strategy, TEST_OVERRIDE_TTL_SECS)?;
    let mut successes = 0_usize;
    let mut latencies_ms = Vec::new();
    let mut errors = Vec::new();

    for _ in 0..attempts {
        match prober.probe_tls(domain, target_ip, ATTEMPT_TIMEOUT) {
            TlsAttemptOutcome::Success { latency_ms } => {
                successes += 1;
                latencies_ms.push(latency_ms);
            }
            TlsAttemptOutcome::Failed { reason, .. } => {
                errors.push(reason);
            }
        }
    }

    Ok((successes, latencies_ms, errors))
}

/// Ранжирует испытания по успешности и медианной задержке.
pub(crate) fn rank_trials(trials: &mut [StrategyTrial]) {
    trials.sort_by(|left, right| {
        left.tier()
            .cmp(&right.tier())
            .then_with(|| {
                let left_score = left.total_successes() * right.total_attempts();
                let right_score = right.total_successes() * left.total_attempts();
                right_score.cmp(&left_score)
            })
            .then_with(|| right.recheck_successes.cmp(&left.recheck_successes))
            .then_with(|| {
                left.median_latency_ms()
                    .unwrap_or(u64::MAX)
                    .cmp(&right.median_latency_ms().unwrap_or(u64::MAX))
            })
            .then_with(|| left.order_index.cmp(&right.order_index))
    });
}

#[must_use]
fn median_u64(values: &[u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) / 2)
    }
}

/// Разрешает домен через системный DNS и DoH; при расхождении или sinkhole выбирает DoH IPv4.
fn resolve_target_dns_and_doh(domain: &str) -> TargetResolution {
    let system_raw = (domain, 0u16)
        .to_socket_addrs()
        .map(|addresses| {
            let mut values: Vec<String> = addresses.map(|addr| addr.ip().to_string()).collect();
            values.sort();
            values.dedup();
            values
        })
        .map_err(|error| error.to_string());
    let system_had_ipv6 = system_raw.as_ref().ok().is_some_and(|values| {
        values
            .iter()
            .any(|value| value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()))
    });
    let system_ipv4 = system_raw.map(|values| {
        values
            .into_iter()
            .filter(|value| value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv4()))
            .collect::<Vec<_>>()
    });
    let ipv6_only = system_had_ipv6 && system_ipv4.as_ref().is_ok_and(Vec::is_empty);
    let system_sinkhole = system_ipv4
        .as_ref()
        .is_ok_and(|values| system_is_sinkhole(values));

    let doh_answer = doh::query_a(domain, DOH_TIMEOUT);
    let system_addresses = system_ipv4.clone().unwrap_or_default();
    let mut doh_addresses: Vec<String> = doh_answer
        .as_ref()
        .map(|answer| answer.addresses.iter().map(ToString::to_string).collect())
        .unwrap_or_default();
    doh_addresses.sort();
    doh_addresses.dedup();

    let verdict_system = if system_sinkhole {
        Ok(Vec::new())
    } else {
        system_ipv4.clone()
    };
    let dns_status = dns_verdict(&verdict_system, ipv6_only, &doh_answer);

    // Приоритет DoH IPv4 при любом успешном DoH-ответе гарантирует, что при
    // DNS-подмене или расхождении (mismatch) пробы идут к настоящему серверу, а
    // не к заглушке провайдера.
    let target_ip = if dns_status == "doh_nxdomain" {
        None
    } else if let Some(doh_ip) = doh_answer
        .as_ref()
        .ok()
        .and_then(|answer| answer.addresses.first().copied())
    {
        Some(doh_ip)
    } else if !system_sinkhole {
        system_addresses
            .iter()
            .find_map(|addr| addr.parse::<Ipv4Addr>().ok())
    } else {
        None
    };

    TargetResolution {
        domain: domain.to_owned(),
        dns_status,
        system_addresses,
        system_sinkhole,
        system_error: system_ipv4.err(),
        doh_addresses,
        doh_error: doh_answer.err().map(|error| error.to_string()),
        target_ip,
    }
}

/// Строит минимальный валидный TLS 1.2 ClientHello с расширением `server_name`.
#[must_use]
pub(crate) fn build_tls_client_hello(host: &str) -> Vec<u8> {
    let name = host.as_bytes();
    let name_len = u16::try_from(name.len()).unwrap_or(u16::MAX);
    let sni_list_len = 1_u16.saturating_add(2).saturating_add(name_len);
    let sni_ext_len = 2_u16.saturating_add(sni_list_len);

    let mut extensions = Vec::new();
    // 0x0000: server_name
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&sni_ext_len.to_be_bytes());
    extensions.extend_from_slice(&sni_list_len.to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&name_len.to_be_bytes());
    extensions.extend_from_slice(name);

    // 0x000b: ec_point_formats (uncompressed)
    extensions.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);

    // 0x000a: supported_groups (x25519, secp256r1)
    extensions.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 0x000d: signature_algorithms
    extensions.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01,
    ]);

    let mut body = Vec::new();
    // TLS 1.2 legacy version
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte client random
    body.extend_from_slice(&[
        0x61, 0x64, 0x70, 0x69, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
        0x1b, 0x1c,
    ]);
    // Session ID length = 0
    body.push(0x00);
    // Cipher suites (6 suites = 12 bytes)
    body.extend_from_slice(&[
        0x00, 0x0c, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x13, 0x00, 0x9c,
    ]);
    // Compression methods (null)
    body.extend_from_slice(&[0x01, 0x00]);
    let ext_len = u16::try_from(extensions.len()).unwrap_or(u16::MAX);
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let hs_len = u32::try_from(body.len()).unwrap_or(0);
    handshake.extend_from_slice(&hs_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    let rec_len = u16::try_from(handshake.len()).unwrap_or(u16::MAX);
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[must_use]
fn looks_like_server_hello(payload: &[u8]) -> bool {
    if payload.len() < SERVER_HELLO_MIN_LEN {
        return false;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 {
        return false;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]);
    record_len >= 4 && payload[5] == 0x02
}

fn probe_tls_direct(domain: &str, ip: Ipv4Addr, timeout: Duration) -> TlsAttemptOutcome {
    let started = Instant::now();
    let addr = SocketAddr::from((ip, HTTPS_PORT));
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => stream,
        Err(error) => {
            return TlsAttemptOutcome::Failed {
                latency_ms: Some(started.elapsed().as_millis() as u64),
                reason: format!("tcp connect failed: {error}"),
            };
        }
    };

    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return TlsAttemptOutcome::Failed {
            latency_ms: Some(started.elapsed().as_millis() as u64),
            reason: "timeout after tcp connect".to_owned(),
        };
    }

    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(remaining));
    let _ = stream.set_read_timeout(Some(remaining));

    let client_hello = build_tls_client_hello(domain);
    if let Err(error) = stream
        .write_all(&client_hello)
        .and_then(|()| stream.flush())
    {
        return TlsAttemptOutcome::Failed {
            latency_ms: Some(started.elapsed().as_millis() as u64),
            reason: format!("tls ClientHello write failed: {error}"),
        };
    }

    let mut buffer = [0_u8; SERVER_HELLO_READ_BUF];
    let mut filled = 0_usize;
    while filled < SERVER_HELLO_MIN_LEN {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return TlsAttemptOutcome::Failed {
                latency_ms: Some(started.elapsed().as_millis() as u64),
                reason: "tls ServerHello timeout".to_owned(),
            };
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => {
                return TlsAttemptOutcome::Failed {
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    reason: "connection closed before ServerHello".to_owned(),
                };
            }
            Ok(read) => {
                filled += read;
                if buffer[0] == 0x15 && filled >= 7 {
                    return TlsAttemptOutcome::Failed {
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        reason: format!("tls alert ({},{})", buffer[5], buffer[6]),
                    };
                }
            }
            Err(error) => {
                return TlsAttemptOutcome::Failed {
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    reason: format!("tls ServerHello read failed: {error}"),
                };
            }
        }
    }

    let latency_ms = started.elapsed().as_millis() as u64;
    if looks_like_server_hello(&buffer[..filled]) {
        TlsAttemptOutcome::Success { latency_ms }
    } else {
        TlsAttemptOutcome::Failed {
            latency_ms: Some(latency_ms),
            reason: "unexpected non-ServerHello TLS response".to_owned(),
        }
    }
}
