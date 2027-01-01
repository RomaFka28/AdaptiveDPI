//! Bounded DNS-over-HTTPS A-record lookup through WinHTTP.
//!
//! The opt-in resolver needs current addresses for a small allowlist when the
//! system resolver is poisoned. This module performs a GET against `dns.google`
//! (with `edns_client_subnet=0.0.0.0/0`) and falls back to `cloudflare-dns.com`,
//! `1.1.1.1` and `1.0.0.1` when the preceding lookup fails or returns no A
//! records (outside NXDOMAIN), using a fixed JSON accept header: no redirects,
//! no cookies, no authentication and a hard body cap. Each attempt receives a
//! capped slice of the shared request deadline so a stalled primary endpoint
//! leaves budget for fallbacks. Every failure is a `DohError`; the caller must
//! then fail open with the original DNS query.

use std::ffi::c_void;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use serde_json::Value;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts, WinHttpWebSocketCompleteUpgrade,
    ERROR_WINHTTP_TIMEOUT, INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE,
    WINHTTP_DISABLE_AUTHENTICATION, WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS,
    WINHTTP_FLAG_SECURE, WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_REDIRECT_POLICY,
    WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_CUSTOM,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

/// Pinned DoH endpoint host.
pub const DOH_HOST: &str = "dns.google";
/// Pinned DoH JSON path prefix.
pub const DOH_PATH: &str = "/resolve";
/// Fallback DoH endpoint host.
pub const DOH_FALLBACK_HOST: &str = "cloudflare-dns.com";
/// Fallback DoH JSON path prefix.
pub const DOH_FALLBACK_PATH: &str = "/dns-query";
/// Primary DoH IP-bootstrap endpoint host (valid IP SAN, no redirects).
pub const DOH_BOOTSTRAP_PRIMARY_IP: &str = "1.1.1.1";
/// Secondary DoH IP-bootstrap endpoint host (valid IP SAN, no redirects).
pub const DOH_BOOTSTRAP_SECONDARY_IP: &str = "1.0.0.1";
/// Minimum per-attempt timeout floor when sufficient budget remains.
const MIN_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(100);
/// Maximum JSON body accepted from one response.
pub const DOH_MAX_BODY_BYTES: usize = 64 * 1024;
/// WinHTTP option requesting WebSocket upgrade before `WinHttpSendRequest` (winhttp.h: 114).
const WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET: u32 = 114;

/// Default per-phase WinHTTP timeout.
pub const DOH_DEFAULT_TIMEOUT: Duration = Duration::from_secs(6);

const USER_AGENT: &str = "AdaptiveDPI-DNS/0.1";
const ACCEPT_HEADER: &str = "Accept: application/dns-json\r\n";

/// Failure of one DoH lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DohError {
    /// The name is not a plain ASCII DNS name.
    InvalidName,
    /// The timeout is zero.
    InvalidTimeout,
    /// The request exceeded its total deadline.
    Timeout,
    /// A WinHTTP call failed.
    WinHttp {
        /// Operation that failed.
        operation: &'static str,
        /// `GetLastError` value.
        code: u32,
    },
    /// The server answered with a non-200 status.
    Status(u16),
    /// The JSON body exceeded the cap.
    BodyTooLarge,
    /// The body is not the expected DoH JSON.
    InvalidJson,
}

impl std::fmt::Display for DohError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidName => f.write_str("name is not a plain ASCII DNS name"),
            Self::InvalidTimeout => f.write_str("timeout must be greater than zero"),
            Self::Timeout => f.write_str("the DoH request exceeded its deadline"),
            Self::WinHttp { operation, code } => {
                write!(f, "WinHTTP {operation} failed with code {code}")
            }
            Self::Status(status) => write!(f, "DoH server returned HTTP {status}"),
            Self::BodyTooLarge => f.write_str("DoH body is larger than the cap"),
            Self::InvalidJson => f.write_str("DoH body is not valid JSON"),
        }
    }
}

impl std::error::Error for DohError {}

/// Parsed DoH answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohAnswer {
    /// DNS RCODE from the JSON `Status` field (0 = NOERROR, 3 = NXDOMAIN).
    pub status: u16,
    /// A records in answer order.
    pub addresses: Vec<Ipv4Addr>,
    /// Smallest TTL across A answers, when present.
    pub min_ttl: Option<u32>,
}

/// Resolves an IPv4 address list through `dns.google`, falling back to
/// `cloudflare-dns.com`, `1.1.1.1` and `1.0.0.1` when preceding lookups fail
/// or return no A records (excluding `NXDOMAIN`).
///
/// # Errors
///
/// Returns `DohError` for an invalid name, zero timeout, WinHTTP failure,
/// non-200 status, oversized body or malformed JSON when all endpoints fail.
pub fn query_a(name: &str, timeout: Duration) -> Result<DohAnswer, DohError> {
    resolve_with_fetcher(name, timeout, https_get)
}

fn google_query_path(name: &str) -> String {
    format!("{DOH_PATH}?name={name}&type=A&edns_client_subnet=0.0.0.0/0")
}

fn cloudflare_query_path(name: &str) -> String {
    format!("{DOH_FALLBACK_PATH}?name={name}&type=A")
}

fn resolve_with_fetcher(
    name: &str,
    timeout: Duration,
    mut fetch: impl FnMut(&str, &str, Duration) -> Result<Vec<u8>, DohError>,
) -> Result<DohAnswer, DohError> {
    let name = normalize_name(name)?;
    if timeout.is_zero() {
        return Err(DohError::InvalidTimeout);
    }

    let google_path = google_query_path(&name);
    let cloudflare_path = cloudflare_query_path(&name);
    let endpoints = [
        (DOH_HOST, google_path.as_str()),
        (DOH_FALLBACK_HOST, cloudflare_path.as_str()),
        (DOH_BOOTSTRAP_PRIMARY_IP, cloudflare_path.as_str()),
        (DOH_BOOTSTRAP_SECONDARY_IP, cloudflare_path.as_str()),
    ];

    let budget = RequestBudget::from_timeout(timeout);
    let mut last_empty: Option<DohAnswer> = None;
    let mut last_error: Option<DohError> = None;

    for (idx, &(host, path)) in endpoints.iter().enumerate() {
        let remaining_attempts = endpoints.len() - idx;
        let Ok(attempt_timeout) = budget.attempt_timeout(remaining_attempts) else {
            return match last_empty {
                Some(answer) => Ok(answer),
                None => Err(DohError::Timeout),
            };
        };

        match fetch(host, path, attempt_timeout).and_then(|body| parse_json(&body)) {
            Ok(answer) if !answer.addresses.is_empty() || answer.status == 3 => {
                return Ok(answer);
            }
            Ok(answer) => {
                if answer.status == 0 || last_empty.as_ref().is_none_or(|prev| prev.status != 0) {
                    last_empty = Some(answer);
                }
            }
            Err(err) => {
                last_error = Some(err);
            }
        }
    }

    match last_empty {
        Some(answer) => Ok(answer),
        None => Err(last_error.unwrap_or(DohError::Timeout)),
    }
}

/// Parses the DoH JSON body.
fn parse_json(body: &[u8]) -> Result<DohAnswer, DohError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| DohError::InvalidJson)?;
    let status = value
        .get("Status")
        .and_then(Value::as_u64)
        .and_then(|status| u16::try_from(status).ok())
        .ok_or(DohError::InvalidJson)?;
    let mut addresses = Vec::new();
    let mut min_ttl: Option<u32> = None;
    if let Some(answers) = value.get("Answer").and_then(Value::as_array) {
        for answer in answers {
            let kind = answer.get("type").and_then(Value::as_u64);
            let Some(data) = answer.get("data").and_then(Value::as_str) else {
                continue;
            };
            if kind != Some(1) {
                continue;
            }
            let Ok(address) = data.parse::<Ipv4Addr>() else {
                continue;
            };
            addresses.push(address);
            if let Some(ttl) = answer.get("TTL").and_then(Value::as_u64) {
                if let Ok(ttl) = u32::try_from(ttl) {
                    min_ttl = Some(min_ttl.map_or(ttl, |current| current.min(ttl)));
                }
            }
        }
    }
    let min_ttl = if addresses.is_empty() { None } else { min_ttl };
    Ok(DohAnswer {
        status,
        addresses,
        min_ttl,
    })
}

/// Validates a plain DNS name and lower-cases it.
fn normalize_name(name: &str) -> Result<String, DohError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return Err(DohError::InvalidName);
    }
    let mut normalized = String::with_capacity(name.len());
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DohError::InvalidName);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(DohError::InvalidName);
        }
        if !normalized.is_empty() {
            normalized.push('.');
        }
        normalized.push_str(&label.to_ascii_lowercase());
    }
    Ok(normalized)
}

/// Wall-clock deadline shared across every WinHTTP phase of one request.
///
/// `None` represents a non-expiring horizon when `Instant::now() + timeout`
/// overflows `Instant` (for example `Duration::MAX`).
#[derive(Clone, Copy, Debug)]
struct RequestBudget {
    deadline: Option<Instant>,
}

/// Splits `remaining` across `remaining_attempts` with a 100ms floor (never
/// exceeding `remaining`). Returns `None` when no budget or attempts remain.
fn per_attempt_timeout(remaining: Duration, remaining_attempts: usize) -> Option<Duration> {
    if remaining.is_zero() || remaining_attempts == 0 {
        return None;
    }
    if remaining == Duration::MAX || remaining_attempts == 1 {
        return Some(remaining);
    }
    let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX);
    let share = remaining / divisor;
    Some(share.max(MIN_ATTEMPT_TIMEOUT).min(remaining))
}

impl RequestBudget {
    fn from_timeout(timeout: Duration) -> Self {
        Self {
            deadline: Instant::now().checked_add(timeout),
        }
    }

    fn remaining(&self) -> Result<Duration, DohError> {
        let Some(deadline) = self.deadline else {
            return Ok(Duration::MAX);
        };
        deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(DohError::Timeout)
    }

    fn attempt_timeout(&self, remaining_attempts: usize) -> Result<Duration, DohError> {
        let remaining = self.remaining()?;
        per_attempt_timeout(remaining, remaining_attempts).ok_or(DohError::Timeout)
    }

    fn remaining_ms(&self) -> Result<i32, DohError> {
        let ms = i32::try_from(self.remaining()?.as_millis()).unwrap_or(i32::MAX);
        // WinHTTP treats 0 as infinite timeout; clamp sub-millisecond remainders to 1 ms.
        Ok(ms.max(1))
    }
}

fn apply_timeouts(handle: *mut c_void, budget: &RequestBudget) -> Result<(), DohError> {
    let timeout_ms = budget.remaining_ms()?;
    // SAFETY: the WinHTTP handle is live and every timeout is positive.
    let applied =
        unsafe { WinHttpSetTimeouts(handle, timeout_ms, timeout_ms, timeout_ms, timeout_ms) };
    if applied == 0 {
        return Err(last_winhttp("WinHttpSetTimeouts"));
    }
    Ok(())
}

/// Detail returned by [`probe_tls_detailed`] when the TLS handshake and
/// HTTP header exchange succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsProbeDetail {
    /// Numeric HTTP status code returned by the server.
    pub http_status: u16,
}

/// Maps a [`DohError`] to a coarse error kind label and optional WinHTTP/Win32
/// error code.
#[must_use]
pub fn classify_winhttp_error(err: &DohError) -> (&'static str, Option<u32>) {
    match err {
        DohError::Timeout => ("timeout", None),
        DohError::WinHttp { code: 12002, .. } => ("timeout", Some(12002)),
        DohError::WinHttp {
            code: code @ (12175 | 12044 | 12045 | 12038 | 12037 | 12057 | 12169),
            ..
        } => ("cert_error", Some(*code)),
        DohError::WinHttp { code: 12029, .. } => ("connect_error", Some(12029)),
        DohError::WinHttp {
            code: code @ (12030 | 12031),
            ..
        } => ("reset", Some(*code)),
        DohError::WinHttp { code: 12007, .. } => ("dns_error", Some(12007)),
        DohError::WinHttp { code, .. } => ("winhttp_error", Some(*code)),
        _ => ("winhttp_error", None),
    }
}

/// Performs a TLS handshake with certificate validation against `host` through
/// the system resolver and returns the HTTP status code from the headers.
///
/// WinHttp validates the certificate against the requested host, so any HTTP
/// status (including 403 or 503) still proves the address really serves this
/// name; only a transport, certificate or DNS failure returns an error.
pub fn probe_tls_detailed(host: &str, timeout: Duration) -> Result<TlsProbeDetail, DohError> {
    let budget = RequestBudget::from_timeout(timeout);
    // No proxy: the probe must reach the address the hosts block names, and a
    // proxy would resolve the name itself and prove nothing about the pin.
    let (_session, _connect, request) =
        open_request(host, "/", &budget, WINHTTP_ACCESS_TYPE_NO_PROXY, &[])?;
    // Headers only: a large page must not turn a good certificate into a
    // failure, so the body is never read here.
    let http_status = send_request(&request, &budget)?;
    Ok(TlsProbeDetail { http_status })
}

/// Returns true when `host` completes a TLS handshake with a valid
/// certificate for its name through the system resolver.
///
/// WinHttp validates the certificate against the requested host, so any HTTP
/// status (including 403) still proves the address really serves this name;
/// only a transport, certificate or DNS failure returns false. The caller
/// uses this to keep a pin only after the block points at the address.
#[must_use]
pub fn probe_tls(host: &str, timeout: Duration) -> bool {
    probe_tls_detailed(host, timeout).is_ok()
}

/// Any completed exchange proves the certificate; only a transport failure
/// is a failed probe.
#[cfg(test)]
fn probe_result(result: Result<u16, DohError>) -> bool {
    result.is_ok()
}

/// Outcome of a bounded direct HTTPS GET body probe through WinHTTP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpsBodyProbeOutcome {
    /// Response headers were received and body reading ended cleanly (EOF or `max_bytes` cap).
    Completed {
        /// Numeric HTTP status code.
        status: u16,
        /// Number of body bytes read (at most `max_bytes`).
        bytes_read: usize,
        /// Parsed `Content-Length` header value when present.
        content_length: Option<u64>,
        /// True when reading stopped because `max_bytes` was reached.
        reached_cap: bool,
    },
    /// WinHTTP failed before response headers/body began (e.g. TLS/SChannel, DNS, connect error).
    PreBodyError {
        /// Human-readable error detail.
        reason: String,
    },
    /// Connection failed or reset mid-body after HTTP headers were received.
    MidBodyError {
        /// Numeric HTTP status code received before the body failed.
        status: u16,
        /// Number of body bytes read before the error.
        bytes_read: usize,
        /// Parsed `Content-Length` header value when present.
        content_length: Option<u64>,
        /// Human-readable error detail.
        reason: String,
    },
    /// Body read timed out after HTTP headers were received.
    MidBodyTimeout {
        /// Numeric HTTP status code received before the timeout.
        status: u16,
        /// Number of body bytes read before the timeout.
        bytes_read: usize,
        /// Parsed `Content-Length` header value when present.
        content_length: Option<u64>,
        /// Human-readable error detail.
        reason: String,
    },
}

/// Performs a bounded HTTPS GET with `WINHTTP_ACCESS_TYPE_NO_PROXY` and reads at most
/// `max_bytes` of the response body under strict per-phase and total timeouts.
#[must_use]
pub fn probe_https_body(
    host: &str,
    path: &str,
    timeout: Duration,
    max_bytes: usize,
) -> HttpsBodyProbeOutcome {
    let budget = RequestBudget::from_timeout(timeout);
    let (_session, _connect, request) =
        match open_request(host, path, &budget, WINHTTP_ACCESS_TYPE_NO_PROXY, &[]) {
            Ok(handles) => handles,
            Err(error) => {
                return HttpsBodyProbeOutcome::PreBodyError {
                    reason: error.to_string(),
                };
            }
        };

    let status = match send_request(&request, &budget) {
        Ok(status) => status,
        Err(error) => {
            return HttpsBodyProbeOutcome::PreBodyError {
                reason: error.to_string(),
            };
        }
    };

    let content_length = query_content_length(&request);
    if max_bytes == 0 {
        return HttpsBodyProbeOutcome::Completed {
            status,
            bytes_read: 0,
            content_length,
            reached_cap: true,
        };
    }

    let mut bytes_read = 0_usize;
    let mut chunk = vec![0_u8; 4096.min(max_bytes)];

    loop {
        if let Err(error) = apply_timeouts(request.0, &budget) {
            return match error {
                DohError::Timeout => HttpsBodyProbeOutcome::MidBodyTimeout {
                    status,
                    bytes_read,
                    content_length,
                    reason: error.to_string(),
                },
                other => HttpsBodyProbeOutcome::MidBodyError {
                    status,
                    bytes_read,
                    content_length,
                    reason: other.to_string(),
                },
            };
        }

        let mut available: u32 = 0;
        // SAFETY: the request handle is live and the output size is written only on success.
        let queried = unsafe { WinHttpQueryDataAvailable(request.0, &mut available) };
        if queried == 0 {
            return classify_mid_body_winhttp_error(
                status,
                last_winhttp("WinHttpQueryDataAvailable"),
                bytes_read,
                content_length,
            );
        }
        if available == 0 {
            return HttpsBodyProbeOutcome::Completed {
                status,
                bytes_read,
                content_length,
                reached_cap: false,
            };
        }

        let remaining = max_bytes.saturating_sub(bytes_read);
        if remaining == 0 {
            return HttpsBodyProbeOutcome::Completed {
                status,
                bytes_read,
                content_length,
                reached_cap: true,
            };
        }

        let wanted = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(remaining)
            .min(chunk.len());
        let mut read: u32 = 0;
        // SAFETY: the request handle is live, `chunk` holds at least `wanted` bytes,
        // and the byte count is written only on success.
        let loaded = unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                wanted as u32,
                &mut read,
            )
        };
        if loaded == 0 {
            return classify_mid_body_winhttp_error(
                status,
                last_winhttp("WinHttpReadData"),
                bytes_read,
                content_length,
            );
        }

        let read = usize::try_from(read).unwrap_or(0).min(wanted);
        bytes_read = bytes_read.saturating_add(read);
        if read == 0 {
            return HttpsBodyProbeOutcome::Completed {
                status,
                bytes_read,
                content_length,
                reached_cap: false,
            };
        }
        if bytes_read >= max_bytes {
            return HttpsBodyProbeOutcome::Completed {
                status,
                bytes_read,
                content_length,
                reached_cap: true,
            };
        }
    }
}

fn classify_mid_body_winhttp_error(
    status: u16,
    error: DohError,
    bytes_read: usize,
    content_length: Option<u64>,
) -> HttpsBodyProbeOutcome {
    match error {
        DohError::Timeout => HttpsBodyProbeOutcome::MidBodyTimeout {
            status,
            bytes_read,
            content_length,
            reason: error.to_string(),
        },
        DohError::WinHttp { code, .. } if code == ERROR_WINHTTP_TIMEOUT => {
            HttpsBodyProbeOutcome::MidBodyTimeout {
                status,
                bytes_read,
                content_length,
                reason: error.to_string(),
            }
        }
        other => HttpsBodyProbeOutcome::MidBodyError {
            status,
            bytes_read,
            content_length,
            reason: other.to_string(),
        },
    }
}

/// Outcome of a bounded direct HTTPS GET response probe (including body bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpsResponseOutcome {
    /// Response headers were received and body reading ended cleanly (EOF or `max_bytes` cap).
    Completed {
        /// Numeric HTTP status code.
        status: u16,
        /// Body bytes read (at most `max_bytes`).
        body: Vec<u8>,
        /// Parsed `Content-Length` header value when present.
        content_length: Option<u64>,
        /// True when reading stopped because `max_bytes` was reached.
        reached_cap: bool,
        /// Optional `Location` response header value (redirects are never followed).
        location: Option<String>,
    },
    /// WinHTTP failed before response headers/body began (e.g. TLS/SChannel, DNS, connect error).
    PreBodyError {
        /// Human-readable error detail.
        reason: String,
    },
    /// Connection failed or reset mid-body after HTTP headers were received.
    MidBodyError {
        /// Numeric HTTP status code received before the body failed.
        status: u16,
        /// Number of body bytes read before the error.
        bytes_read: usize,
        /// Parsed `Content-Length` header value when present.
        content_length: Option<u64>,
        /// Human-readable error detail.
        reason: String,
    },
    /// Body read timed out after HTTP headers were received.
    MidBodyTimeout {
        /// Numeric HTTP status code received before the timeout.
        status: u16,
        /// Number of body bytes read before the timeout.
        bytes_read: usize,
        /// Parsed `Content-Length` header value when present.
        content_length: Option<u64>,
        /// Human-readable error detail.
        reason: String,
    },
}

/// Response metadata from a TLS WebSocket upgrade handshake probe (RFC 6455).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsUpgradeResponse {
    /// Numeric HTTP status code (`101` for a valid upgrade).
    pub status: u16,
    /// True when WinHTTP completed the native upgrade (`WinHttpWebSocketCompleteUpgrade`).
    pub completed: bool,
    /// Value of the `Upgrade` response header, if present.
    pub upgrade: Option<String>,
    /// Value of the `Connection` response header, if present.
    pub connection: Option<String>,
    /// Value of the `Sec-WebSocket-Accept` response header, if present.
    pub accept: Option<String>,
}

/// Performs a bounded HTTPS GET with `WINHTTP_ACCESS_TYPE_NO_PROXY`, strict TLS certificate
/// validation (`WINHTTP_FLAG_SECURE`), redirects/auth/cookies disabled, an optional `Host`
/// header override, and reads at most `max_bytes` of the response body.
#[must_use]
pub fn probe_https_response(
    sni_host: &str,
    host_header_override: Option<&str>,
    path: &str,
    timeout: Duration,
    max_bytes: usize,
) -> HttpsResponseOutcome {
    let extra_header = match host_header_override {
        Some(override_host) => {
            if !is_safe_host_override(override_host) {
                return HttpsResponseOutcome::PreBodyError {
                    reason: "invalid Host header override".to_owned(),
                };
            }
            Some(format!("Host: {override_host}\r\n"))
        }
        None => None,
    };

    let extra_headers: Vec<&str> = extra_header.as_deref().into_iter().collect();
    let budget = RequestBudget::from_timeout(timeout);
    let (_session, _connect, request) = match open_request(
        sni_host,
        path,
        &budget,
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        &extra_headers,
    ) {
        Ok(handles) => handles,
        Err(error) => {
            return HttpsResponseOutcome::PreBodyError {
                reason: error.to_string(),
            };
        }
    };

    let status = match send_request(&request, &budget) {
        Ok(status) => status,
        Err(error) => {
            return HttpsResponseOutcome::PreBodyError {
                reason: error.to_string(),
            };
        }
    };

    let content_length = query_content_length(&request);
    let location = query_header_string(&request, "Location");
    if max_bytes == 0 {
        return HttpsResponseOutcome::Completed {
            status,
            body: Vec::new(),
            content_length,
            reached_cap: true,
            location,
        };
    }

    let mut body = Vec::new();
    let mut chunk = vec![0_u8; 4096.min(max_bytes)];

    loop {
        if let Err(error) = apply_timeouts(request.0, &budget) {
            return classify_mid_body_response_error(status, error, body.len(), content_length);
        }

        let mut available: u32 = 0;
        // SAFETY: the request handle is live and the output size is written only on success.
        let queried = unsafe { WinHttpQueryDataAvailable(request.0, &mut available) };
        if queried == 0 {
            return classify_mid_body_response_error(
                status,
                last_winhttp("WinHttpQueryDataAvailable"),
                body.len(),
                content_length,
            );
        }
        if available == 0 {
            return HttpsResponseOutcome::Completed {
                status,
                body,
                content_length,
                reached_cap: false,
                location,
            };
        }

        let remaining = max_bytes.saturating_sub(body.len());
        if remaining == 0 {
            return HttpsResponseOutcome::Completed {
                status,
                body,
                content_length,
                reached_cap: true,
                location,
            };
        }

        let wanted = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(remaining)
            .min(chunk.len());
        let mut read: u32 = 0;
        // SAFETY: the request handle is live, `chunk` holds at least `wanted` bytes,
        // and the byte count is written only on success.
        let loaded = unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                wanted as u32,
                &mut read,
            )
        };
        if loaded == 0 {
            return classify_mid_body_response_error(
                status,
                last_winhttp("WinHttpReadData"),
                body.len(),
                content_length,
            );
        }

        let read = usize::try_from(read).unwrap_or(0).min(wanted);
        body.extend_from_slice(&chunk[..read]);
        if read == 0 {
            return HttpsResponseOutcome::Completed {
                status,
                body,
                content_length,
                reached_cap: false,
                location,
            };
        }
        if body.len() >= max_bytes {
            return HttpsResponseOutcome::Completed {
                status,
                body,
                content_length,
                reached_cap: true,
                location,
            };
        }
    }
}

/// Performs an RFC 6455 WebSocket upgrade handshake probe over TLS (`WINHTTP_FLAG_SECURE`,
/// `WINHTTP_ACCESS_TYPE_NO_PROXY`). WinHTTP owns generation and validation of `Upgrade`,
/// `Connection`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version`, and `Sec-WebSocket-Accept`
/// via `WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET` + `WinHttpWebSocketCompleteUpgrade`.
///
/// # Errors
///
/// Returns `DohError` if the deadline expires or a WinHTTP call fails.
pub fn probe_https_websocket_upgrade(
    host: &str,
    path: &str,
    timeout: Duration,
) -> Result<WsUpgradeResponse, DohError> {
    let budget = RequestBudget::from_timeout(timeout);
    let (_session, _connect, request) =
        open_request(host, path, &budget, WINHTTP_ACCESS_TYPE_NO_PROXY, &[])?;
    // SAFETY: request handle is live and WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET takes null/0.
    // Do NOT add manual Upgrade/Connection/Sec-WebSocket-* headers alongside this option.
    let ws_opt =
        unsafe { WinHttpSetOption(request.0, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, null(), 0) };
    if ws_opt == 0 {
        return Err(last_winhttp("WinHttpSetOption"));
    }
    let status = send_request(&request, &budget)?;
    let upgrade = query_header_string(&request, "Upgrade");
    let connection = query_header_string(&request, "Connection");
    let accept = query_header_string(&request, "Sec-WebSocket-Accept");
    let completed = if status == 101 {
        // SAFETY: request handle received HTTP 101 with WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET;
        // the returned handle is wrapped in `Request` so it is always closed on drop.
        let ws = Request(unsafe { WinHttpWebSocketCompleteUpgrade(request.0, 0) });
        !ws.0.is_null()
    } else {
        false
    };
    Ok(WsUpgradeResponse {
        status,
        completed,
        upgrade,
        connection,
        accept,
    })
}

fn is_safe_host_override(value: &str) -> bool {
    !value.is_empty()
        && !value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == 0)
}

fn classify_mid_body_response_error(
    status: u16,
    error: DohError,
    bytes_read: usize,
    content_length: Option<u64>,
) -> HttpsResponseOutcome {
    match error {
        DohError::Timeout => HttpsResponseOutcome::MidBodyTimeout {
            status,
            bytes_read,
            content_length,
            reason: error.to_string(),
        },
        DohError::WinHttp { code, .. } if code == ERROR_WINHTTP_TIMEOUT => {
            HttpsResponseOutcome::MidBodyTimeout {
                status,
                bytes_read,
                content_length,
                reason: error.to_string(),
            }
        }
        other => HttpsResponseOutcome::MidBodyError {
            status,
            bytes_read,
            content_length,
            reason: other.to_string(),
        },
    }
}

/// Reads all occurrences of a custom string response header as UTF-8, joined with `", "`.
fn query_header_string(request: &Request, name: &str) -> Option<String> {
    let header_name = wide(name);
    let mut values = Vec::new();
    let mut index: u32 = 0;
    loop {
        let mut probe_index = index;
        let mut byte_len: u32 = 0;
        // SAFETY: probing with a null buffer and zero length queries the required buffer size.
        let first = unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_CUSTOM,
                header_name.as_ptr(),
                null_mut(),
                &mut byte_len,
                &mut probe_index,
            )
        };
        if first != 0 || byte_len == 0 {
            break;
        }
        // SAFETY: GetLastError has no preconditions.
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            break;
        }
        let u16_len = (byte_len as usize).div_ceil(size_of::<u16>());
        let mut buffer = vec![0_u16; u16_len];
        let Ok(mut written) = u32::try_from(buffer.len().saturating_mul(size_of::<u16>())) else {
            break;
        };
        let mut read_index = index;
        // SAFETY: `request.0` is live, `header_name` is NUL-terminated, and `buffer` holds `written` bytes.
        let queried = unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_CUSTOM,
                header_name.as_ptr(),
                buffer.as_mut_ptr().cast(),
                &mut written,
                &mut read_index,
            )
        };
        if queried == 0 {
            break;
        }
        let valid_u16_len = (written as usize / size_of::<u16>()).min(buffer.len());
        let slice = &buffer[..valid_u16_len];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        values.push(String::from_utf16_lossy(&slice[..end]));
        if read_index <= index {
            break;
        }
        index = read_index;
    }
    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

/// Reads the optional numeric `Content-Length` response header.
fn query_content_length(request: &Request) -> Option<u64> {
    let mut value: u32 = 0;
    let mut length = size_of::<u32>() as u32;
    // SAFETY: the request handle is live, the query asks for a numeric header
    // and the output buffer is a live u32 of the declared size.
    let queried = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut value as *mut u32).cast(),
            &mut length,
            null_mut(),
        )
    };
    (queried != 0).then_some(u64::from(value))
}

/// One bounded HTTPS GET against `host`.
fn https_get(host: &str, path: &str, timeout: Duration) -> Result<Vec<u8>, DohError> {
    let budget = RequestBudget::from_timeout(timeout);
    let (_session, _connect, request) = open_request(
        host,
        path,
        &budget,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        &[ACCEPT_HEADER],
    )?;
    let status = send_request(&request, &budget)?;
    if status != 200 {
        return Err(DohError::Status(status));
    }
    read_body(&request, &budget)
}

/// Opens one secured GET request; the returned handles keep it alive.
fn open_request(
    host: &str,
    path: &str,
    budget: &RequestBudget,
    access_type: u32,
    extra_headers: &[&str],
) -> Result<(Session, Connect, Request), DohError> {
    budget.remaining()?;
    let agent = wide(USER_AGENT);
    // SAFETY: the agent string is NUL-terminated and no proxy arguments are
    // passed; the returned session handle is checked and owned below.
    let session = Session(unsafe { WinHttpOpen(agent.as_ptr(), access_type, null(), null(), 0) });
    if session.0.is_null() {
        return Err(last_winhttp("WinHttpOpen"));
    }
    apply_timeouts(session.0, budget)?;

    let host = wide(host);
    // SAFETY: the session is live, the host is NUL-terminated and the port is
    // the documented HTTPS default.
    let connect = Connect(unsafe {
        WinHttpConnect(session.0, host.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0)
    });
    if connect.0.is_null() {
        return Err(last_winhttp("WinHttpConnect"));
    }

    let verb = wide("GET");
    let object = wide(path);
    // SAFETY: both strings are NUL-terminated, no referrer or accept types are
    // passed and the flag forces TLS.
    let request = Request(unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            object.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    });
    if request.0.is_null() {
        return Err(last_winhttp("WinHttpOpenRequest"));
    }

    let disabled =
        WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES;
    // SAFETY: the request handle is live and the option value is a live u32.
    let applied = unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&disabled as *const u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    if applied == 0 {
        return Err(last_winhttp("WinHttpSetOption"));
    }
    let redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    // SAFETY: same as above; the redirect policy is an extra guard.
    let applied = unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&redirect_policy as *const u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    if applied == 0 {
        return Err(last_winhttp("WinHttpSetOption"));
    }

    for header in extra_headers {
        let headers = wide(header);
        // SAFETY: the request handle is live, the header is NUL-terminated and the
        // explicit length excludes the terminator. Each call adds/replaces a single header
        // as required by WinHTTP when WINHTTP_ADDREQ_FLAG_REPLACE is set.
        let added = unsafe {
            WinHttpAddRequestHeaders(
                request.0,
                headers.as_ptr(),
                (headers.len() - 1) as u32,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            )
        };
        if added == 0 {
            return Err(last_winhttp("WinHttpAddRequestHeaders"));
        }
    }
    Ok((session, connect, request))
}

/// Sends the request and returns the HTTP status after the TLS handshake.
fn send_request(request: &Request, budget: &RequestBudget) -> Result<u16, DohError> {
    apply_timeouts(request.0, budget)?;
    // SAFETY: the request handle is live; this is a body-less GET.
    let sent = unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) };
    if sent == 0 {
        return Err(last_winhttp("WinHttpSendRequest"));
    }
    apply_timeouts(request.0, budget)?;
    // SAFETY: the request handle is live and no context is needed.
    let received = unsafe { WinHttpReceiveResponse(request.0, null_mut()) };
    if received == 0 {
        return Err(last_winhttp("WinHttpReceiveResponse"));
    }
    query_status(request)
}

/// Reads the response body with a hard cap.
fn read_body(request: &Request, budget: &RequestBudget) -> Result<Vec<u8>, DohError> {
    let mut body = Vec::new();
    loop {
        apply_timeouts(request.0, budget)?;
        let mut available: u32 = 0;
        // SAFETY: the request handle is live and the output size is written
        // only on success.
        let queried = unsafe { WinHttpQueryDataAvailable(request.0, &mut available) };
        if queried == 0 {
            return Err(last_winhttp("WinHttpQueryDataAvailable"));
        }
        if available == 0 {
            return Ok(body);
        }
        let remaining = DOH_MAX_BODY_BYTES.saturating_sub(body.len());
        if remaining == 0 {
            return Err(DohError::BodyTooLarge);
        }
        let wanted = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(remaining);
        let mut chunk = vec![0u8; wanted];
        let mut read: u32 = 0;
        // SAFETY: the request handle is live, the buffer holds exactly wanted
        // bytes and the count is written only on success.
        let loaded = unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                wanted as u32,
                &mut read,
            )
        };
        if loaded == 0 {
            return Err(last_winhttp("WinHttpReadData"));
        }
        let read = usize::try_from(read).unwrap_or(0).min(wanted);
        body.extend_from_slice(&chunk[..read]);
        if read == 0 {
            return Ok(body);
        }
    }
}

/// Reads the numeric HTTP status code.
fn query_status(request: &Request) -> Result<u16, DohError> {
    let mut status: u32 = 0;
    let mut length = size_of::<u32>() as u32;
    // SAFETY: the request handle is live, the query asks for a numeric status
    // and the output buffer is a live u32 of the declared size.
    let queried = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut length,
            null_mut(),
        )
    };
    if queried == 0 {
        return Err(last_winhttp("WinHttpQueryHeaders"));
    }
    u16::try_from(status).map_err(|_| DohError::InvalidJson)
}

fn last_winhttp(operation: &'static str) -> DohError {
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { GetLastError() };
    DohError::WinHttp { operation, code }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn close_winhttp_handle(handle: *mut c_void) {
    if !handle.is_null() {
        // SAFETY: the non-null handle came from WinHTTP and is closed once.
        unsafe { WinHttpCloseHandle(handle) };
    }
}

struct Session(*mut c_void);
impl Drop for Session {
    fn drop(&mut self) {
        close_winhttp_handle(self.0);
    }
}

struct Connect(*mut c_void);
impl Drop for Connect {
    fn drop(&mut self) {
        close_winhttp_handle(self.0);
    }
}

struct Request(*mut c_void);
impl Drop for Request {
    fn drop(&mut self) {
        close_winhttp_handle(self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_completed_exchange_is_a_successful_probe() {
        assert!(probe_result(Ok(200)));
        assert!(probe_result(Ok(301)));
        assert!(
            probe_result(Ok(403)),
            "a denial page still proves the certificate"
        );
        assert!(!probe_result(Err(DohError::WinHttp {
            operation: "WinHttpReceiveResponse",
            code: 12175,
        })));
        assert!(!probe_result(Err(DohError::InvalidTimeout)));
    }

    #[test]
    fn classify_winhttp_error_covers_full_code_matrix() {
        assert_eq!(
            classify_winhttp_error(&DohError::Timeout),
            ("timeout", None)
        );
        assert_eq!(
            classify_winhttp_error(&DohError::WinHttp {
                operation: "WinHttpReceiveResponse",
                code: 12002,
            }),
            ("timeout", Some(12002))
        );
        for code in [12175, 12044, 12045, 12038, 12037, 12057, 12169] {
            assert_eq!(
                classify_winhttp_error(&DohError::WinHttp {
                    operation: "WinHttpSendRequest",
                    code,
                }),
                ("cert_error", Some(code)),
                "unexpected classification for cert code {code}"
            );
        }
        assert_eq!(
            classify_winhttp_error(&DohError::WinHttp {
                operation: "WinHttpSendRequest",
                code: 12029,
            }),
            ("connect_error", Some(12029))
        );
        for code in [12030, 12031] {
            assert_eq!(
                classify_winhttp_error(&DohError::WinHttp {
                    operation: "WinHttpReceiveResponse",
                    code,
                }),
                ("reset", Some(code)),
                "unexpected classification for reset code {code}"
            );
        }
        assert_eq!(
            classify_winhttp_error(&DohError::WinHttp {
                operation: "WinHttpSendRequest",
                code: 12007,
            }),
            ("dns_error", Some(12007))
        );
        assert_eq!(
            classify_winhttp_error(&DohError::WinHttp {
                operation: "WinHttpSendRequest",
                code: 12152,
            }),
            ("winhttp_error", Some(12152))
        );
        assert_eq!(
            classify_winhttp_error(&DohError::InvalidTimeout),
            ("winhttp_error", None)
        );
        assert_eq!(
            classify_winhttp_error(&DohError::InvalidJson),
            ("winhttp_error", None)
        );
        assert_eq!(
            classify_winhttp_error(&DohError::BodyTooLarge),
            ("winhttp_error", None)
        );
    }
    #[test]
    fn parses_a_answers_and_ttl() {
        let body = br#"{"Status":0,"Answer":[{"name":"example.com","type":1,"TTL":60,"data":"192.0.2.1"},{"name":"example.com","type":1,"TTL":30,"data":"192.0.2.2"},{"name":"example.com","type":28,"TTL":5,"data":"::1"}]}"#;
        let answer = parse_json(body).expect("json");
        assert_eq!(answer.status, 0);
        assert_eq!(
            answer.addresses,
            vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert_eq!(answer.min_ttl, Some(30));
    }

    #[test]
    fn reports_no_ttl_when_answers_omit_it() {
        let body = br#"{"Status":0,"Answer":[{"type":1,"data":"192.0.2.1"}]}"#;
        let answer = parse_json(body).expect("json");
        assert_eq!(answer.min_ttl, None);
    }

    #[test]
    fn parses_nxdomain_and_nodata() {
        let nxdomain = parse_json(br#"{"Status":3}"#).expect("json");
        assert_eq!(nxdomain.status, 3);
        assert!(nxdomain.addresses.is_empty());
        assert_eq!(nxdomain.min_ttl, None);
    }

    #[test]
    fn rejects_invalid_json_and_names() {
        assert_eq!(parse_json(b"not json"), Err(DohError::InvalidJson));
        assert_eq!(parse_json(br#"{"Answer":[]}"#), Err(DohError::InvalidJson));
        assert_eq!(normalize_name("bad name"), Err(DohError::InvalidName));
        assert_eq!(normalize_name("bad..name"), Err(DohError::InvalidName));
        assert_eq!(normalize_name("EXAMPLE.com."), Ok("example.com".to_owned()));
    }

    #[test]
    fn dropping_null_winhttp_handles_does_not_call_close_handle() {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
        const SENTINEL: u32 = 0x1234_5678;

        // SAFETY: SetLastError / GetLastError only access thread-local state.
        unsafe { SetLastError(SENTINEL) };
        drop(Session(null_mut()));
        assert_eq!(unsafe { GetLastError() }, SENTINEL);

        unsafe { SetLastError(SENTINEL) };
        drop(Connect(null_mut()));
        assert_eq!(unsafe { GetLastError() }, SENTINEL);

        unsafe { SetLastError(SENTINEL) };
        drop(Request(null_mut()));
        assert_eq!(unsafe { GetLastError() }, SENTINEL);
    }

    #[test]
    fn google_query_path_disables_ecs() {
        assert_eq!(
            google_query_path("example.com"),
            "/resolve?name=example.com&type=A&edns_client_subnet=0.0.0.0/0"
        );
        assert_eq!(
            cloudflare_query_path("example.com"),
            "/dns-query?name=example.com&type=A"
        );
    }

    #[test]
    fn primary_a_records_do_not_call_fallback() {
        let mut calls = Vec::new();
        let answer =
            resolve_with_fetcher("Example.COM.", Duration::from_secs(2), |host, path, _| {
                calls.push((host.to_owned(), path.to_owned()));
                Ok(br#"{"Status":0,"Answer":[{"type":1,"TTL":60,"data":"192.0.2.10"}]}"#.to_vec())
            })
            .expect("primary A record answer");

        assert_eq!(answer.addresses, vec![Ipv4Addr::new(192, 0, 2, 10)]);
        assert_eq!(
            calls,
            vec![(
                DOH_HOST.to_owned(),
                "/resolve?name=example.com&type=A&edns_client_subnet=0.0.0.0/0".to_owned(),
            )]
        );
    }

    #[test]
    fn primary_nxdomain_does_not_call_fallback() {
        let mut calls = Vec::new();
        let answer = resolve_with_fetcher(
            "missing.example",
            Duration::from_secs(2),
            |host, path, _| {
                calls.push((host.to_owned(), path.to_owned()));
                Ok(br#"{"Status":3}"#.to_vec())
            },
        )
        .expect("primary NXDOMAIN answer");

        assert_eq!(answer.status, 3);
        assert!(answer.addresses.is_empty());
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, DOH_HOST);
    }

    #[test]
    fn primary_cname_only_falls_back_to_cloudflare() {
        let mut calls = Vec::new();
        let answer = resolve_with_fetcher(
            "cdn.example.com",
            Duration::from_secs(2),
            |host, path, _| {
                calls.push((host.to_owned(), path.to_owned()));
                match host {
                    DOH_HOST => Ok(
                        br#"{"Status":0,"Answer":[{"type":5,"TTL":60,"data":"edge.example.net."}]}"#
                            .to_vec(),
                    ),
                    DOH_FALLBACK_HOST => Ok(
                        br#"{"Status":0,"Answer":[{"type":1,"TTL":45,"data":"198.51.100.2"}]}"#
                            .to_vec(),
                    ),
                    _ => panic!("unexpected host {host}"),
                }
            },
        )
        .expect("fallback A record answer");

        assert_eq!(answer.addresses, vec![Ipv4Addr::new(198, 51, 100, 2)]);
        assert_eq!(answer.min_ttl, Some(45));
        assert_eq!(
            calls,
            vec![
                (
                    DOH_HOST.to_owned(),
                    "/resolve?name=cdn.example.com&type=A&edns_client_subnet=0.0.0.0/0".to_owned(),
                ),
                (
                    DOH_FALLBACK_HOST.to_owned(),
                    "/dns-query?name=cdn.example.com&type=A".to_owned(),
                ),
            ]
        );
    }

    #[test]
    fn primary_transport_error_falls_back_to_cloudflare() {
        let mut calls = Vec::new();
        let answer =
            resolve_with_fetcher("example.org", Duration::from_secs(2), |host, path, _| {
                calls.push((host.to_owned(), path.to_owned()));
                match host {
                    DOH_HOST => Err(DohError::Timeout),
                    DOH_FALLBACK_HOST => Ok(
                        br#"{"Status":0,"Answer":[{"type":1,"TTL":30,"data":"203.0.113.5"}]}"#
                            .to_vec(),
                    ),
                    _ => panic!("unexpected host {host}"),
                }
            })
            .expect("fallback answer after primary error");

        assert_eq!(answer.addresses, vec![Ipv4Addr::new(203, 0, 113, 5)]);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, DOH_HOST);
        assert_eq!(calls[1].0, DOH_FALLBACK_HOST);
    }

    #[test]
    fn fallback_chain_reaches_ip_bootstrap_in_order() {
        let total = Duration::from_secs(4);
        let mut calls = Vec::new();
        let answer = resolve_with_fetcher("example.net", total, |host, path, attempt_timeout| {
            calls.push((host.to_owned(), path.to_owned(), attempt_timeout));
            match host {
                DOH_HOST => Err(DohError::Timeout),
                DOH_FALLBACK_HOST => Err(DohError::Status(503)),
                DOH_BOOTSTRAP_PRIMARY_IP => Ok(br#"{"Status":0,"Answer":[]}"#.to_vec()),
                DOH_BOOTSTRAP_SECONDARY_IP => Ok(
                    br#"{"Status":0,"Answer":[{"type":1,"TTL":20,"data":"198.51.100.42"}]}"#
                        .to_vec(),
                ),
                _ => panic!("unexpected host {host}"),
            }
        })
        .expect("secondary IP bootstrap succeeds");

        assert_eq!(answer.addresses, vec![Ipv4Addr::new(198, 51, 100, 42)]);
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls[0].0, DOH_HOST,
            "first attempt must be primary dns.google"
        );
        assert_eq!(
            calls[0].1,
            "/resolve?name=example.net&type=A&edns_client_subnet=0.0.0.0/0"
        );
        assert_eq!(calls[1].0, DOH_FALLBACK_HOST);
        assert_eq!(calls[1].1, "/dns-query?name=example.net&type=A");
        assert_eq!(calls[2].0, DOH_BOOTSTRAP_PRIMARY_IP);
        assert_eq!(calls[2].1, "/dns-query?name=example.net&type=A");
        assert_eq!(calls[3].0, DOH_BOOTSTRAP_SECONDARY_IP);
        assert_eq!(calls[3].1, "/dns-query?name=example.net&type=A");
        // Each attempt receives a strictly smaller slice than the total budget.
        for &(ref host, _, attempt_timeout) in &calls {
            assert!(!attempt_timeout.is_zero(), "{host} got zero timeout");
            assert!(
                attempt_timeout < total,
                "{host} got {attempt_timeout:?}, expected less than {total:?}"
            );
        }
    }

    #[test]
    fn all_endpoints_failing_returns_last_error() {
        let mut calls = Vec::new();
        let err = resolve_with_fetcher("example.org", Duration::from_secs(4), |host, _, _| {
            calls.push(host.to_owned());
            match host {
                DOH_HOST => Err(DohError::Timeout),
                DOH_FALLBACK_HOST => Err(DohError::Status(502)),
                DOH_BOOTSTRAP_PRIMARY_IP => Err(DohError::Status(503)),
                DOH_BOOTSTRAP_SECONDARY_IP => Err(DohError::Status(504)),
                _ => panic!("unexpected host {host}"),
            }
        });

        assert_eq!(err, Err(DohError::Status(504)));
        assert_eq!(
            calls,
            vec![
                DOH_HOST.to_owned(),
                DOH_FALLBACK_HOST.to_owned(),
                DOH_BOOTSTRAP_PRIMARY_IP.to_owned(),
                DOH_BOOTSTRAP_SECONDARY_IP.to_owned(),
            ]
        );
    }

    #[test]
    fn primary_empty_and_fallback_errors_return_primary_empty() {
        let mut calls = Vec::new();
        let answer =
            resolve_with_fetcher("nodata.example", Duration::from_secs(2), |host, _, _| {
                calls.push(host.to_owned());
                match host {
                    DOH_HOST => Ok(br#"{"Status":0,"Answer":[]}"#.to_vec()),
                    DOH_FALLBACK_HOST | DOH_BOOTSTRAP_PRIMARY_IP | DOH_BOOTSTRAP_SECONDARY_IP => {
                        Err(DohError::Status(503))
                    }
                    _ => panic!("unexpected host {host}"),
                }
            })
            .expect("primary empty answer when fallbacks fail");

        assert_eq!(answer.status, 0);
        assert!(answer.addresses.is_empty());
        assert_eq!(answer.min_ttl, None);
        assert_eq!(calls.len(), 4);
    }

    #[test]
    fn primary_empty_noerror_not_overwritten_by_servfail() {
        let mut calls = Vec::new();
        let answer =
            resolve_with_fetcher("nodata.example", Duration::from_secs(4), |host, _, _| {
                calls.push(host.to_owned());
                match host {
                    DOH_HOST => Ok(br#"{"Status":0,"Answer":[]}"#.to_vec()),
                    DOH_FALLBACK_HOST => Ok(br#"{"Status":2,"Answer":[]}"#.to_vec()),
                    DOH_BOOTSTRAP_PRIMARY_IP | DOH_BOOTSTRAP_SECONDARY_IP => {
                        Err(DohError::Status(503))
                    }
                    _ => panic!("unexpected host {host}"),
                }
            })
            .expect("empty NOERROR preserved over SERVFAIL");

        assert_eq!(answer.status, 0);
        assert!(answer.addresses.is_empty());
        assert_eq!(answer.min_ttl, None);
        assert_eq!(calls.len(), 4);
    }

    #[test]
    fn validation_runs_before_fetch() {
        let mut called = false;
        assert_eq!(
            resolve_with_fetcher("bad name", Duration::from_secs(1), |_, _, _| {
                called = true;
                unreachable!("fetch must not run for invalid name");
            }),
            Err(DohError::InvalidName)
        );
        assert_eq!(
            resolve_with_fetcher("example.com", Duration::ZERO, |_, _, _| {
                called = true;
                unreachable!("fetch must not run for zero timeout");
            }),
            Err(DohError::InvalidTimeout)
        );
        assert!(!called);
    }

    #[test]
    fn per_attempt_timeout_slices_budget_and_handles_edges() {
        assert_eq!(
            per_attempt_timeout(Duration::from_secs(4), 4),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            per_attempt_timeout(Duration::from_secs(3), 3),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            per_attempt_timeout(Duration::from_secs(2), 2),
            Some(Duration::from_secs(1))
        );
        assert_eq!(
            per_attempt_timeout(Duration::from_secs(1), 1),
            Some(Duration::from_secs(1))
        );

        // Floor applies when share < 100ms and remaining >= 100ms.
        assert_eq!(
            per_attempt_timeout(Duration::from_millis(250), 4),
            Some(Duration::from_millis(100))
        );
        // Never exceeds remaining when remaining < 100ms.
        assert_eq!(
            per_attempt_timeout(Duration::from_millis(50), 4),
            Some(Duration::from_millis(50))
        );
        // Non-expiring horizon stays Duration::MAX.
        assert_eq!(per_attempt_timeout(Duration::MAX, 4), Some(Duration::MAX));
        // Exhausted budget or zero attempts returns None.
        assert_eq!(per_attempt_timeout(Duration::ZERO, 4), None);
        assert_eq!(per_attempt_timeout(Duration::from_secs(1), 0), None);
    }

    #[test]
    fn request_budget_reports_remaining_and_times_out_when_expired() {
        let active = RequestBudget::from_timeout(Duration::from_secs(1));
        assert!(active.remaining().is_ok());
        assert!(active.remaining_ms().is_ok());
        assert!(active.attempt_timeout(4).is_ok());

        let expired = RequestBudget::from_timeout(Duration::ZERO);
        assert_eq!(expired.remaining(), Err(DohError::Timeout));
        assert_eq!(expired.remaining_ms(), Err(DohError::Timeout));
        assert_eq!(expired.attempt_timeout(4), Err(DohError::Timeout));

        let max_budget = RequestBudget::from_timeout(Duration::MAX);
        assert_eq!(max_budget.remaining(), Ok(Duration::MAX));
        assert_eq!(max_budget.remaining_ms(), Ok(i32::MAX));
        assert_eq!(max_budget.attempt_timeout(4), Ok(Duration::MAX));
    }

    #[test]
    fn large_timeout_does_not_overflow_deadline() {
        let answer =
            resolve_with_fetcher("example.org", Duration::MAX, |host, _, budget| match host {
                DOH_HOST => Err(DohError::Status(503)),
                DOH_FALLBACK_HOST => {
                    assert_eq!(budget, Duration::MAX);
                    Ok(
                        br#"{"Status":0,"Answer":[{"type":1,"TTL":30,"data":"203.0.113.5"}]}"#
                            .to_vec(),
                    )
                }
                _ => panic!("unexpected host {host}"),
            })
            .expect("fallback succeeds without Instant overflow");

        assert_eq!(answer.addresses, vec![Ipv4Addr::new(203, 0, 113, 5)]);
    }

    #[test]
    fn exhausted_budget_on_primary_skips_fallback() {
        let mut calls = Vec::new();
        let err = resolve_with_fetcher("example.org", Duration::from_millis(10), |host, _, _| {
            calls.push(host.to_owned());
            std::thread::sleep(Duration::from_millis(30));
            Err(DohError::Status(503))
        });

        assert_eq!(err, Err(DohError::Timeout));
        assert_eq!(calls, vec![DOH_HOST.to_owned()]);

        let mut empty_calls = Vec::new();
        let empty =
            resolve_with_fetcher("nodata.example", Duration::from_millis(10), |host, _, _| {
                empty_calls.push(host.to_owned());
                std::thread::sleep(Duration::from_millis(30));
                Ok(br#"{"Status":0,"Answer":[]}"#.to_vec())
            })
            .expect("empty primary answer when budget expires before fallback");

        assert_eq!(empty.status, 0);
        assert!(empty.addresses.is_empty());
        assert_eq!(empty_calls, vec![DOH_HOST.to_owned()]);
    }

    #[test]
    fn fallback_receives_only_capped_remaining_budget() {
        let total = Duration::from_secs(2);
        let mut timeouts = Vec::new();
        let answer = resolve_with_fetcher("example.org", total, |host, _, budget| {
            timeouts.push((host.to_owned(), budget));
            match host {
                DOH_HOST => {
                    std::thread::sleep(Duration::from_millis(30));
                    Err(DohError::Timeout)
                }
                DOH_FALLBACK_HOST => Ok(
                    br#"{"Status":0,"Answer":[{"type":1,"TTL":30,"data":"203.0.113.5"}]}"#.to_vec(),
                ),
                _ => panic!("unexpected host {host}"),
            }
        })
        .expect("fallback succeeds within remaining budget");

        assert_eq!(answer.addresses, vec![Ipv4Addr::new(203, 0, 113, 5)]);
        assert_eq!(timeouts.len(), 2);
        assert_eq!(timeouts[0].0, DOH_HOST);
        assert!(timeouts[0].1 <= total / 4);
        assert_eq!(timeouts[1].0, DOH_FALLBACK_HOST);
        assert!(!timeouts[1].1.is_zero());
        assert!(timeouts[1].1 < total);
    }

    #[test]
    fn host_override_rejects_empty_whitespace_and_control_chars() {
        assert!(is_safe_host_override("www.youtube.com"));
        assert!(is_safe_host_override("cdn.discordapp.com"));
        assert!(!is_safe_host_override(""));
        assert!(!is_safe_host_override("   "));
        assert!(!is_safe_host_override("www.youtube.com "));
        assert!(!is_safe_host_override("www.youtube.com\t"));
        assert!(!is_safe_host_override("www.you tube.com"));
        assert!(!is_safe_host_override("www.youtube.com\r\nX-Injected: 1"));
        assert!(!is_safe_host_override("www.youtube.com\0"));
        assert!(!is_safe_host_override("www.youtube.com\x01"));
        assert!(!is_safe_host_override("www.youtube.com\x7f"));
    }
}
