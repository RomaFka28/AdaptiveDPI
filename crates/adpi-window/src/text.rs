//! ASCII text, hexadecimal and time helpers shared by every module.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns true when every byte is printable ASCII (0x20..=0x7e).
#[must_use]
pub fn is_ascii_text(value: &str) -> bool {
    value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// Replaces every non-ASCII or control character with `?`, and line breaks
/// or tabs with a single space.
///
/// Diagnostics and evidence must stay readable in a plain console and in a
/// parser that assumes ASCII; the original value is never needed for a
/// decision. Whitespace becomes a space rather than `?` so a captured JSON
/// document that ends with a newline stays parseable.
#[must_use]
pub fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_graphic() || character == ' ' {
                character
            } else if matches!(character, '\n' | '\r' | '\t') {
                // Keep command output single-line without corrupting JSON
                // documents that end with a newline: whitespace becomes a
                // space instead of a replacement character.
                ' '
            } else {
                '?'
            }
        })
        .collect()
}

/// Renders a path as ASCII text for a message.
#[must_use]
pub fn display_path(path: &Path) -> String {
    sanitize(&path.display().to_string())
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// Parses exactly `bytes * 2` hexadecimal characters and returns lowercase.
///
/// # Errors
///
/// Returns a precise message when the length or a character is wrong.
pub fn parse_hex_exact(value: &str, bytes: usize, label: &str) -> Result<String, String> {
    let expected = bytes * 2;
    if value.len() != expected {
        return Err(format!(
            "{label} must be exactly {expected} hexadecimal characters, got {}",
            value.len()
        ));
    }
    if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{label} contains a non-hexadecimal character"));
    }
    Ok(value.to_ascii_lowercase())
}

/// Current UTC time in milliseconds, never earlier than `previous`.
///
/// Wall clocks can step backwards; journal timestamps must not. Every
/// recorded step and the finish time go through this helper.
#[must_use]
pub fn monotonic_next(previous: u64) -> u64 {
    unix_now_ms().max(previous)
}

/// Current UTC time in milliseconds since the Unix epoch.
#[must_use]
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{hex_lower, is_ascii_text, monotonic_next, parse_hex_exact, sanitize};

    #[test]
    fn hex_round_trip_is_lowercase() {
        assert_eq!(hex_lower(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(
            parse_hex_exact("00ABff", 3, "digest").expect("valid"),
            "00abff"
        );
    }

    #[test]
    fn hex_rejects_length_and_characters() {
        assert!(parse_hex_exact("00", 3, "digest")
            .expect_err("short")
            .contains("exactly 6"));
        assert!(parse_hex_exact("00zz", 2, "digest")
            .expect_err("non-hex")
            .contains("non-hexadecimal"));
    }

    #[test]
    fn monotonic_next_never_moves_backwards() {
        assert!(monotonic_next(u64::MAX) == u64::MAX);
        let now = monotonic_next(0);
        assert!(now >= monotonic_next(0).saturating_sub(1));
    }

    #[test]
    fn sanitize_keeps_ascii_and_replaces_everything_else() {
        assert_eq!(sanitize("ok / text"), "ok / text");
        assert_eq!(sanitize("caf\u{e9}\n\t"), "caf?  ");
        assert!(is_ascii_text("plain"));
        assert!(!is_ascii_text("caf\u{e9}"));
    }

    #[test]
    fn sanitize_keeps_a_newline_terminated_json_document_parseable() {
        let cleaned = sanitize("{\"status\":\"installed\"}\r\n");
        assert_eq!(cleaned, "{\"status\":\"installed\"}  ");
        let parsed: serde_json::Value = serde_json::from_str(cleaned.trim()).expect("json");
        assert_eq!(parsed["status"], "installed");
    }
}
