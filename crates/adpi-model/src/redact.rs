//! Shared privacy sanitization and pseudonymization helpers for diagnostic reports.
//!
//! Used by `adpi-cli` (`doctor --issue`), `adpi-gui` (Issue report preview & copy),
//! and any future exporter so secret/path/IP/domain masking stays consistent across
//! binaries without duplicating regexes or dragging in platform dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

/// Replacement marker for redacted credentials and secrets.
pub const REDACTED_MARKER: &str = "[REDACTED]";
/// Replacement marker for masked user profile directory names.
pub const USER_MARKER: &str = "<user>";
/// Replacement marker for masked UNC server names.
pub const HOST_MARKER: &str = "<host>";
/// Replacement marker for masked UNC share names.
pub const SHARE_MARKER: &str = "<share>";

/// Default control domains kept readable in public diagnostic reports.
pub const DEFAULT_ALLOWLIST_DOMAINS: &[&str] = &["example.com"];

const SECRET_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "api_key",
    "api-key",
    "apikey",
    "x-api-key",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "authorization",
    "proxy-authorization",
    "proxy_authorization",
    "proxyauthorization",
    "credential",
    "private_key",
    "private-key",
    "cookie",
    "set-cookie",
    "session",
];

/// Common file extensions and non-domain dotted identifiers kept intact during domain masking.
const NON_DOMAIN_TLDS: &[&str] = &[
    "log", "toml", "yaml", "yml", "json", "txt", "exe", "dll", "ps1", "psm1", "md", "rs", "sys",
    "bak", "cfg", "ini", "conf", "xml", "csv", "tmp", "lock", "cat", "inf", "pdb", "zip", "tar",
    "gz", "7z", "png", "jpg", "jpeg", "svg", "ico", "html", "css", "js", "ts", "tsx", "jsx", "map",
    "ipv4", "ipv6", "status", "verdict", "error", "ok", "ms", "enabled", "state", "mode", "code",
    "hint", "name", "label", "summary", "path", "file", "dir", "key", "val", "value", "len", "raw",
    "count", "total", "bytes",
];

/// Controls how aggressively diagnostic text is sanitized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SanitizeMode {
    /// Safe for public sharing (GitHub Issues): masks secrets, user/UNC paths,
    /// public IPv4/IPv6 addresses (`<IP-N>`), and non-allowlisted domains (`<DOMAIN-N>`).
    Public,
    /// Keeps IPs and domains readable for local debugging while still redacting
    /// secrets, credentials, user profile names, and UNC hosts/shares.
    Detailed,
}

/// Stateful sanitizer preserving deterministic `<IP-N>` and `<DOMAIN-N>` aliases within one report.
#[derive(Clone, Debug)]
pub struct Sanitizer {
    mode: SanitizeMode,
    ip_map: BTreeMap<String, String>,
    ip_counter: usize,
    domain_map: BTreeMap<String, String>,
    domain_counter: usize,
    allowlist_domains: BTreeSet<String>,
}

impl Sanitizer {
    /// Creates a new sanitizer for the given mode with [`DEFAULT_ALLOWLIST_DOMAINS`].
    #[must_use]
    pub fn new(mode: SanitizeMode) -> Self {
        let allowlist_domains = DEFAULT_ALLOWLIST_DOMAINS
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();
        Self {
            mode,
            ip_map: BTreeMap::new(),
            ip_counter: 0,
            domain_map: BTreeMap::new(),
            domain_counter: 0,
            allowlist_domains,
        }
    }

    /// Creates a sanitizer in [`SanitizeMode::Public`] mode.
    #[must_use]
    pub fn public() -> Self {
        Self::new(SanitizeMode::Public)
    }

    /// Adds a domain to the allowlist so it is kept readable even in [`SanitizeMode::Public`].
    pub fn allow_domain(&mut self, domain: &str) {
        let normalized = domain.trim().trim_end_matches('.').to_lowercase();
        if !normalized.is_empty() {
            self.allowlist_domains.insert(normalized);
        }
    }

    /// Sanitizes free-form text according to the configured [`SanitizeMode`].
    #[must_use]
    pub fn sanitize(&mut self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for (line_idx, line) in input.split('\n').enumerate() {
            if line_idx > 0 {
                out.push('\n');
            }
            let s1 = redact_proxy_urls(line);
            let s2 = redact_bearer_and_basic_tokens(&s1);
            let s3 = redact_key_values(&s2);
            let s4 = redact_github_tokens(&s3);
            let s5 = redact_user_and_unc_paths(&s4);
            if self.mode == SanitizeMode::Public {
                let s6 = self.pseudonymize_ips(&s5);
                let s7 = self.pseudonymize_domains(&s6);
                out.push_str(&s7);
            } else {
                out.push_str(&s5);
            }
        }
        out
    }

    /// Explicitly pseudonymizes a single domain name in [`SanitizeMode::Public`] mode.
    #[must_use]
    pub fn sanitize_domain(&mut self, domain: &str) -> String {
        let trimmed = domain.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if self.mode == SanitizeMode::Detailed {
            return trimmed.to_owned();
        }
        let normalized = trimmed.trim_end_matches('.').to_lowercase();
        if self.allowlist_domains.contains(&normalized) {
            return trimmed.to_owned();
        }
        self.domain_pseudonym(&normalized)
    }

    fn ip_pseudonym(&mut self, key: String) -> String {
        if let Some(existing) = self.ip_map.get(&key) {
            return existing.clone();
        }
        self.ip_counter += 1;
        let alias = format!("<IP-{}>", self.ip_counter);
        self.ip_map.insert(key, alias.clone());
        alias
    }

    fn domain_pseudonym(&mut self, key: &str) -> String {
        if let Some(existing) = self.domain_map.get(key) {
            return existing.clone();
        }
        self.domain_counter += 1;
        let alias = format!("<DOMAIN-{}>", self.domain_counter);
        self.domain_map.insert(key.to_owned(), alias.clone());
        alias
    }

    fn pseudonymize_ips(&mut self, line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut i = 0;
        let len = line.len();
        while i < len {
            let rest = &line[i..];
            let prev = line[..i].chars().next_back();
            let ch = rest.chars().next().unwrap_or('\0');

            // Fast path: IPv4/IPv6 candidate starts at an ASCII hex digit or `::` (never a lone `:`).
            // Block when preceded by an alphanumeric/underscore/`'.'` char so keys like `id:203.0.113.10`
            // and `v6:2001:db8::1` never get swallowed into the IP token, while a single `:` is allowed.
            let starts_double_colon = rest.starts_with("::");
            let prev_blocks =
                prev.is_some_and(|p| p.is_ascii_alphanumeric() || matches!(p, '_' | '.'));
            let is_cand_start = (ch.is_ascii_hexdigit() || starts_double_colon) && !prev_blocks;

            if is_cand_start {
                let end_rel = rest
                    .find(|c: char| !c.is_ascii_hexdigit() && !matches!(c, '.' | ':' | '%'))
                    .unwrap_or(rest.len());
                let raw_tok = &rest[..end_rel];
                let tok = raw_tok.trim_end_matches(['.', ':']);
                if !tok.is_empty() {
                    let trailing = &raw_tok[tok.len()..];
                    if let Some(replaced) = self.try_replace_ip_token(tok) {
                        out.push_str(&replaced);
                        out.push_str(trailing);
                        i += end_rel;
                        continue;
                    }
                    // Handle IPv4:port (e.g. 203.0.113.10:443).
                    if let Some(colon_pos) = tok.rfind(':') {
                        let host_part = &tok[..colon_pos];
                        let port_part = &tok[colon_pos + 1..];
                        if !host_part.contains(':')
                            && !port_part.is_empty()
                            && port_part.bytes().all(|b| b.is_ascii_digit())
                        {
                            if let Some(replaced) = self.try_replace_ip_token(host_part) {
                                out.push_str(&replaced);
                                out.push(':');
                                out.push_str(port_part);
                                out.push_str(trailing);
                                i += end_rel;
                                continue;
                            }
                        }
                    }
                }
                // Candidate did not parse as an IP; advance by one char so an IP after `:` still matches.
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }

            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn try_replace_ip_token(&mut self, token: &str) -> Option<String> {
        let addr_str = match token.find('%') {
            Some(zone_idx) => &token[..zone_idx],
            None => token,
        };
        if addr_str.contains('.') && !addr_str.contains(':') {
            // Strict IPv4: must have exactly 4 octets so versions like 1.2.1 stay intact.
            let mut parts = addr_str.split('.');
            let (Some(a), Some(b), Some(c), Some(d), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return None;
            };
            let parse_octet = |s: &str| -> Option<u8> {
                if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                s.parse::<u8>().ok()
            };
            let octets = [
                parse_octet(a)?,
                parse_octet(b)?,
                parse_octet(c)?,
                parse_octet(d)?,
            ];
            let ip = std::net::Ipv4Addr::from(octets);
            if is_preserved_ipv4(ip) {
                return Some(token.to_owned());
            }
            return Some(self.ip_pseudonym(ip.to_string()));
        }

        if addr_str.contains(':') {
            // Reject timestamps like 12:34:56: Ipv6Addr::from_str rejects them cleanly.
            let ip = Ipv6Addr::from_str(addr_str).ok()?;
            if is_preserved_ipv6(ip) {
                return Some(token.to_owned());
            }
            return Some(self.ip_pseudonym(IpAddr::V6(ip).to_string()));
        }

        None
    }

    fn pseudonymize_domains(&mut self, line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let mut i = 0;
        let len = line.len();
        while i < len {
            let ch = line[i..].chars().next().unwrap_or('\0');
            if is_domain_char(ch) {
                let start = i;
                while i < len {
                    let c = line[i..].chars().next().unwrap_or('\0');
                    if is_domain_char(c) {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                let raw_tok = &line[start..i];
                let prev = line[..start].chars().next_back();
                let next = line[i..].chars().next();
                // Skip only known placeholder markers like `<DOMAIN-1>`, `<IP-1>`, `<user>`, `<host>`, `<share>`.
                let in_known_placeholder =
                    prev == Some('<') && next == Some('>') && is_known_placeholder(raw_tok);
                let trimmed = raw_tok.trim_matches('.');
                let leading_dots = raw_tok.find(|c| c != '.').unwrap_or(raw_tok.len());
                let trailing_dots = raw_tok.len() - raw_tok.trim_end_matches('.').len();

                if !in_known_placeholder && !trimmed.is_empty() && is_domain_like(trimmed) {
                    let normalized = trimmed.to_lowercase();
                    if self.allowlist_domains.contains(&normalized) {
                        out.push_str(raw_tok);
                    } else {
                        out.push_str(&raw_tok[..leading_dots]);
                        out.push_str(&self.domain_pseudonym(&normalized));
                        if trailing_dots > 0 {
                            out.push_str(&raw_tok[raw_tok.len() - trailing_dots..]);
                        }
                    }
                } else {
                    out.push_str(raw_tok);
                }
            } else {
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }
}

/// Sanitizes free-form text using a fresh [`Sanitizer`] in the requested mode.
#[must_use]
pub fn sanitize_text(input: &str, mode: SanitizeMode) -> String {
    let mut sanitizer = Sanitizer::new(mode);
    sanitizer.sanitize(input)
}

/// Sanitizes a full diagnostic report for public sharing ([`SanitizeMode::Public`]).
#[must_use]
pub fn sanitize_public_report(input: &str) -> String {
    sanitize_text(input, SanitizeMode::Public)
}

fn is_preserved_ipv4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_link_local()
}

fn is_preserved_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let first = ip.segments()[0];
    // Link-local fe80::/10 or site-local fec0::/10.
    (first & 0xffc0) == 0xfe80 || (first & 0xffc0) == 0xfec0
}

fn is_domain_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '-')
}

fn is_known_placeholder(tok: &str) -> bool {
    matches!(tok, "user" | "host" | "share")
        || tok
            .strip_prefix("DOMAIN-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        || tok
            .strip_prefix("IP-")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_tld(tld: &str) -> bool {
    if tld.chars().count() >= 2 && tld.chars().all(char::is_alphabetic) {
        return true;
    }
    let lower = tld.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("xn--") {
        return !rest.is_empty()
            && !rest.ends_with('-')
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    }
    false
}

fn is_domain_like(token: &str) -> bool {
    if !token.contains('.') || token.contains("..") {
        return false;
    }
    let labels: Vec<&str> = token.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    // TLD must be at least 2 alphabetic characters or a valid punycode A-label (`xn--...`).
    if !is_valid_tld(tld) {
        return false;
    }
    let tld_lower = tld.to_lowercase();
    if NON_DOMAIN_TLDS.contains(&tld_lower.as_str()) {
        return false;
    }
    // At least one non-TLD label must contain an alphabetic character.
    labels[..labels.len() - 1]
        .iter()
        .any(|l| l.chars().any(char::is_alphabetic))
}

fn redact_proxy_urls(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    let mut rest = line;

    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        result.push_str(&rest[..after_scheme]);
        rest = &rest[after_scheme..];

        let authority_end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')'))
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            result.push_str(REDACTED_MARKER);
            result.push('@');
            result.push_str(&authority[at_pos + 1..]);
        } else {
            result.push_str(authority);
        }
        rest = &rest[authority_end..];
    }

    result.push_str(rest);
    result
}

fn redact_bearer_and_basic_tokens(line: &str) -> String {
    let mut out = line.to_owned();
    for scheme in ["bearer ", "basic ", "token "] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut rest = out.as_str();
        loop {
            let lower = rest.to_ascii_lowercase();
            let Some(pos) = lower.find(scheme) else {
                rebuilt.push_str(rest);
                break;
            };
            let prev = rest[..pos].chars().next_back();
            let valid_boundary = !prev.is_some_and(|c| c.is_alphanumeric() || c == '_');
            let prefix_end = pos + scheme.len();
            if !valid_boundary {
                rebuilt.push_str(&rest[..prefix_end]);
                rest = &rest[prefix_end..];
                continue;
            }
            let after = &rest[prefix_end..];
            let token_end = after
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}')
                })
                .unwrap_or(after.len());
            let token = &after[..token_end];
            // For "basic " / "token ", only redact token-like values (avoid masking prose like "Basic information").
            let should_redact = if scheme == "bearer " {
                !token.is_empty()
            } else {
                token.len() >= 8
                    && token.bytes().any(|b| {
                        b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'/' | b'=')
                    })
            };
            rebuilt.push_str(&rest[..prefix_end]);
            if should_redact {
                rebuilt.push_str(REDACTED_MARKER);
            } else {
                rebuilt.push_str(token);
            }
            rest = &after[token_end..];
        }
        out = rebuilt;
    }
    out
}

fn redact_github_tokens(line: &str) -> String {
    let prefixes = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        let rest = &line[i..];
        let prev = line[..i].chars().next_back();
        let valid_start = !prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid_start {
            if let Some(prefix) = prefixes.iter().find(|p| rest.starts_with(**p)) {
                let after = &rest[prefix.len()..];
                let body_len = after
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after.len());
                if body_len >= 16 {
                    out.push_str(REDACTED_MARKER);
                    i += prefix.len() + body_len;
                    continue;
                }
            }
        }
        let ch = rest.chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_key_values(line: &str) -> String {
    let mut out = line.to_owned();

    for sep in ['=', ':'] {
        let mut rebuilt = String::with_capacity(out.len());
        let mut cursor = 0;
        while let Some(rel) = out[cursor..].find(sep) {
            let sep_idx = cursor + rel;
            let key_token_start = find_key_start(&out, sep_idx);
            let raw_key = out[key_token_start..sep_idx]
                .trim()
                .trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | ',' | '['));
            let is_secret = is_secret_key(raw_key);
            let is_auth_header = is_auth_header_key(raw_key);

            rebuilt.push_str(&out[cursor..=sep_idx]);
            cursor = sep_idx + 1;

            if is_secret {
                let mut val_start = cursor;
                while let Some(ch) = out[val_start..].chars().next() {
                    if ch.is_whitespace() {
                        rebuilt.push(ch);
                        val_start += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                let (val_end, open_quote, closed_quote) =
                    find_value_end(&out, val_start, is_auth_header);
                if let Some(q) = open_quote {
                    rebuilt.push(q);
                    rebuilt.push_str(REDACTED_MARKER);
                    if closed_quote {
                        rebuilt.push(q);
                    }
                } else if val_end > val_start {
                    rebuilt.push_str(REDACTED_MARKER);
                }
                cursor = val_end;
            }
        }
        rebuilt.push_str(&out[cursor..]);
        out = rebuilt;
    }

    out
}

fn find_key_start(text: &str, sep_idx: usize) -> usize {
    text[..sep_idx]
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_whitespace() || matches!(c, ',' | ';' | '{' | '(' | '&' | '?'))
        .map_or(0, |(idx, c)| idx + c.len_utf8())
}

fn is_secret_key(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    SECRET_KEYS.iter().any(|needle| lower.contains(needle))
}

fn is_auth_header_key(raw_key: &str) -> bool {
    let lower = raw_key.to_ascii_lowercase();
    lower.contains("authorization") || lower == "cookie" || lower == "set-cookie"
}

fn find_value_end(text: &str, start: usize, allow_spaces: bool) -> (usize, Option<char>, bool) {
    let rest = &text[start..];
    if let Some(first) = rest.chars().next() {
        if first == '"' || first == '\'' {
            let mut escaped = false;
            let content = &rest[first.len_utf8()..];
            for (idx, ch) in content.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == first {
                    return (
                        start + first.len_utf8() + idx + ch.len_utf8(),
                        Some(first),
                        true,
                    );
                }
            }
            return (text.len(), Some(first), false);
        }
    }
    let end = rest
        .find(|c: char| {
            (!allow_spaces && c.is_whitespace()) || matches!(c, ',' | ';' | '}' | ')' | '&')
        })
        .map_or(text.len(), |rel| start + rel);
    (end, None, false)
}

fn redact_user_and_unc_paths(line: &str) -> String {
    let s1 = redact_unc_paths(line);
    let s2 = redact_user_segments(&s1, "Users");
    let s3 = redact_user_segments(&s2, "home");
    replace_ascii_case_insensitive(&s3, "%USERPROFILE%", USER_MARKER)
}

fn redact_unc_paths(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
            let prev_is_word =
                prev.is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\\' | b':'));
            if !prev_is_word {
                let run_len = bytes[i..].iter().take_while(|&&b| b == b'\\').count();
                if run_len == 2 || run_len == 4 {
                    let after_prefix = &line[i + run_len..];
                    // Handle extended-length UNC paths: \\?\UNC\server\share\file (and JSON-escaped form).
                    let (unc_prefix_len, unc_body) = if let Some(rest) =
                        after_prefix.strip_prefix("?\\UNC\\")
                    {
                        (run_len + "?\\UNC\\".len(), rest)
                    } else if let Some(rest) = after_prefix.strip_prefix("?\\unc\\") {
                        (run_len + "?\\unc\\".len(), rest)
                    } else if let Some(rest) = after_prefix.strip_prefix("?\\\\UNC\\\\") {
                        (run_len + "?\\\\UNC\\\\".len(), rest)
                    } else if after_prefix.starts_with("?\\") || after_prefix.starts_with(".\\") {
                        // Skip non-UNC Windows extended-length device paths like \\?\C:\... or \\.\pipe\...
                        out.push_str(&line[i..i + run_len]);
                        i += run_len;
                        continue;
                    } else {
                        (run_len, after_prefix)
                    };
                    let host_end = unc_body
                        .find(|c: char| {
                            matches!(
                                c,
                                '\\' | ' ' | '\t' | '"' | '\'' | '<' | '>' | '|' | ':' | ';'
                            )
                        })
                        .unwrap_or(unc_body.len());
                    let host = &unc_body[..host_end];
                    if !host.is_empty() && host != "<host>" {
                        let rest_after_host = &unc_body[host_end..];
                        let sep_len = rest_after_host
                            .as_bytes()
                            .iter()
                            .take_while(|&&b| b == b'\\')
                            .count();
                        if sep_len == 1 || sep_len == 2 {
                            let after_sep = &rest_after_host[sep_len..];
                            let share_end = after_sep
                                .find(|c: char| {
                                    matches!(
                                        c,
                                        '\\' | ' '
                                            | '\t'
                                            | '"'
                                            | '\''
                                            | '<'
                                            | '>'
                                            | '|'
                                            | ':'
                                            | ';'
                                    )
                                })
                                .unwrap_or(after_sep.len());
                            let share = &after_sep[..share_end];
                            if !share.is_empty() {
                                out.push_str(&line[i..i + unc_prefix_len]);
                                out.push_str(HOST_MARKER);
                                out.push_str(&rest_after_host[..sep_len]);
                                out.push_str(SHARE_MARKER);
                                i += unc_prefix_len + host_end + sep_len + share_end;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_user_segments(line: &str, folder: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let folder_len = folder.len();
    while i < line.len() {
        let rest = &line[i..];
        let ch = rest.chars().next().unwrap_or('\0');
        if ch == '\\' || ch == '/' {
            let sep_len = rest
                .as_bytes()
                .iter()
                .take_while(|&&b| b == b'\\' || b == b'/')
                .count();
            let after_sep = &rest[sep_len..];
            if after_sep.len() > folder_len
                && after_sep.is_char_boundary(folder_len)
                && after_sep[..folder_len].eq_ignore_ascii_case(folder)
            {
                let after_folder = &after_sep[folder_len..];
                let sep2_len = after_folder
                    .as_bytes()
                    .iter()
                    .take_while(|&&b| b == b'\\' || b == b'/')
                    .count();
                if sep2_len > 0 {
                    let after_sep2 = &after_folder[sep2_len..];
                    let seg_end = after_sep2
                        .find(|c: char| {
                            matches!(
                                c,
                                '\\' | '/'
                                    | ' '
                                    | '\t'
                                    | '\r'
                                    | '\n'
                                    | '"'
                                    | '\''
                                    | '|'
                                    | ':'
                                    | ';'
                                    | ','
                                    | ')'
                                    | '}'
                                    | ']'
                            )
                        })
                        .unwrap_or(after_sep2.len());
                    if seg_end > 0 {
                        out.push_str(&rest[..sep_len + folder_len + sep2_len]);
                        out.push_str(USER_MARKER);
                        i += sep_len + folder_len + sep2_len + seg_end;
                        continue;
                    }
                }
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn replace_ascii_case_insensitive(input: &str, needle: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let n_len = needle.len();
    while i < input.len() {
        let rest = &input[i..];
        if rest.len() >= n_len
            && rest.is_char_boundary(n_len)
            && rest[..n_len].eq_ignore_ascii_case(needle)
        {
            out.push_str(replacement);
            i += n_len;
        } else {
            let ch = rest.chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secrets_paths_unc_ips_and_domains_in_public_mode() {
        let fixture = "\
proxy=http://alice:hunter2@203.0.113.10:7890/api\n\
Authorization: Bearer sk_live_abc123\n\
ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n\
path=C:\\Users\\Имя\\AppData\\Local\\AdaptiveDPI\\adaptivedpi.log\n\
mac=/Users/alice/Library/Application Support/AdaptiveDPI\n\
linux=/home/bob/.config/adaptivedpi/settings.toml\n\
unc=\\\\fileserver\\teamshare\\Users\\Alice\\AppData\n\
ip1=203.0.113.10 ip2=198.51.100.7 v6=2001:db8::1 v6_same=2001:db8:0:0:0:0:0:1\n\
keep=127.0.0.1 [::1]:10808 0.0.0.0 :: 169.254.10.20 fe80::1%12\n\
meta=version 1.2.1 time 12:34:56 iso 2026-12-28T12:34:56Z\n\
domains=youtube.com youtube.com discord.com пример.рф example.com\n";

        let out = sanitize_public_report(fixture);

        // Secrets redacted.
        for secret in [
            "hunter2",
            "alice:",
            "sk_live_abc123",
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        ] {
            assert!(!out.contains(secret), "leaked secret `{secret}` in:\n{out}");
        }
        assert!(out.contains(REDACTED_MARKER), "{out}");

        // User paths & UNC redacted.
        for path_leak in ["Имя", "alice", "bob", "fileserver", "teamshare", "Alice"] {
            assert!(
                !out.contains(path_leak),
                "leaked path token `{path_leak}` in:\n{out}"
            );
        }
        assert!(
            out.contains(r"C:\Users\<user>\AppData\Local\AdaptiveDPI\adaptivedpi.log"),
            "{out}"
        );
        assert!(
            out.contains("/Users/<user>/Library/Application Support/AdaptiveDPI"),
            "{out}"
        );
        assert!(
            out.contains("/home/<user>/.config/adaptivedpi/settings.toml"),
            "{out}"
        );
        assert!(
            out.contains(r"\\<host>\<share>\Users\<user>\AppData"),
            "{out}"
        );

        // Public IPs pseudonymized deterministically; special IPs, versions and timestamps preserved.
        assert!(!out.contains("203.0.113.10"), "{out}");
        assert!(!out.contains("198.51.100.7"), "{out}");
        assert!(!out.contains("2001:db8"), "{out}");
        assert!(out.contains("<IP-1>:7890"), "{out}");
        assert_eq!(out.matches("<IP-1>").count(), 2, "{out}");
        assert!(out.contains("<IP-2>"), "{out}");
        assert_eq!(out.matches("<IP-3>").count(), 2, "{out}");
        assert!(
            out.contains("127.0.0.1 [::1]:10808 0.0.0.0 :: 169.254.10.20 fe80::1%12"),
            "{out}"
        );
        assert!(out.contains("version 1.2.1"), "{out}");
        assert!(out.contains("time 12:34:56"), "{out}");
        assert!(out.contains("iso 2026-12-28T12:34:56Z"), "{out}");

        // Non-allowlisted domains (including Unicode IDN) pseudonymized; example.com preserved.
        assert!(!out.contains("youtube.com"), "{out}");
        assert!(!out.contains("discord.com"), "{out}");
        assert!(!out.contains("пример.рф"), "{out}");
        assert!(out.contains("example.com"), "{out}");
        assert_eq!(out.matches("<DOMAIN-1>").count(), 2, "{out}");
        assert!(out.contains("<DOMAIN-2>"), "{out}");
        assert!(out.contains("<DOMAIN-3>"), "{out}");

        // Idempotent.
        assert_eq!(sanitize_public_report(&out), out);
    }

    #[test]
    fn detailed_mode_masks_secrets_and_paths_but_keeps_ips_and_domains() {
        let input =
            "token=secret123 path=C:\\Users\\Alice\\file.log host=youtube.com ip=203.0.113.10";
        let out = sanitize_text(input, SanitizeMode::Detailed);
        assert!(!out.contains("secret123"), "{out}");
        assert!(!out.contains("Alice"), "{out}");
        assert!(out.contains("youtube.com"), "{out}");
        assert!(out.contains("203.0.113.10"), "{out}");
    }

    #[test]
    fn json_escaped_user_and_unc_paths_stay_valid_json() {
        let input =
            r#"{"path":"C:\\Users\\Alice\\AppData","unc":"\\\\fileserver\\teamshare\\doc.txt"}"#;
        let out = sanitize_public_report(input);
        assert!(!out.contains("Alice"), "{out}");
        assert!(!out.contains("fileserver"), "{out}");
        assert!(!out.contains("teamshare"), "{out}");
        assert!(out.contains(r"C:\\Users\\<user>\\AppData"), "{out}");
        assert!(out.contains(r"\\\\<host>\\<share>\\doc.txt"), "{out}");
        let parsed: serde_json::Value = serde_json::from_str(&out).expect("must remain valid JSON");
        assert_eq!(parsed["path"], r"C:\Users\<user>\AppData");
        assert_eq!(parsed["unc"], r"\\<host>\<share>\doc.txt");
    }

    #[test]
    fn extended_length_device_path_preserves_prefix_and_masks_user() {
        let input = r"ext=\\?\C:\Users\Alice\AppData";
        let out = sanitize_public_report(input);
        assert_eq!(out, r"ext=\\?\C:\Users\<user>\AppData");
    }

    #[test]
    fn basic_prose_is_not_redacted() {
        let input = "Basic information about settings";
        assert_eq!(sanitize_public_report(input), input);
    }

    #[test]
    fn sanitize_domain_respects_allowlist_and_is_deterministic() {
        let mut s = Sanitizer::public();
        assert_eq!(s.sanitize_domain("example.com"), "example.com");
        assert_eq!(s.sanitize_domain("youtube.com"), "<DOMAIN-1>");
        assert_eq!(s.sanitize_domain("YOUTUBE.COM"), "<DOMAIN-1>");
        assert_eq!(s.sanitize_domain("пример.рф"), "<DOMAIN-2>");
    }

    #[test]
    fn masks_ips_immediately_after_colon_without_breaking_timestamps() {
        let input = "ip:203.0.113.10 id:203.0.113.10 peer:198.51.100.7:443 v6:2001:db8::1 peer:2001:db8::1 clock=12:34:56";
        let out = sanitize_public_report(input);
        assert!(!out.contains("203.0.113.10"), "{out}");
        assert!(!out.contains("198.51.100.7"), "{out}");
        assert!(!out.contains("2001:db8"), "{out}");
        assert!(out.contains("ip:<IP-1>"), "{out}");
        assert!(out.contains("id:<IP-1>"), "{out}");
        assert!(out.contains("peer:<IP-2>:443"), "{out}");
        assert!(out.contains("v6:<IP-3>"), "{out}");
        assert!(out.contains("peer:<IP-3>"), "{out}");
        assert!(out.contains("clock=12:34:56"), "{out}");
    }

    #[test]
    fn masks_domains_in_angle_brackets_after_backslash_and_punycode() {
        let input = concat!(
            "<youtube.com> <https://youtube.com> host=youtube.com> ",
            r"C:\Users\<user>\AppData\Local\secret.company.com\log.txt ",
            "xn--e1afmkfd.xn--p1ai ",
            r"\\?\UNC\fileserver\teamshare\file.txt ",
            "(path=/home/bob)"
        );
        let out = sanitize_public_report(input);
        for leak in [
            "youtube.com",
            "secret.company.com",
            "xn--e1afmkfd.xn--p1ai",
            "fileserver",
            "teamshare",
            "bob",
        ] {
            assert!(!out.contains(leak), "leaked `{leak}` in:\n{out}");
        }
        assert!(out.contains("<DOMAIN-1>"), "{out}");
        assert!(out.contains(r"\\?\UNC\<host>\<share>\file.txt"), "{out}");
        assert!(out.contains("(path=/home/<user>)"), "{out}");
    }
}
