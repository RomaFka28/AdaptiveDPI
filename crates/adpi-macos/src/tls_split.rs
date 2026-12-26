//! Pure-Rust TLS `ClientHello` record splitting (zero `unsafe`, zero TLS MITM).
//!
//! Splits a single valid TLS `ClientHello` record into two valid TLS records
//! whose concatenated handshake payload is byte-for-byte identical to the
//! original. Returns `None` (fail-open passthrough) on non-TLS, truncated,
//! malformed, oversized, or SNI-less inputs.

/// Split position mode for Tier 0 unprivileged flow strategies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsRecordSplitMode {
    /// Split inside the middle of the second-level domain (e.g. `you|tube.com`).
    MidSld,
    /// Split at the start of the TLS SNI extension (`0x0000`).
    SniExt,
}

impl TlsRecordSplitMode {
    /// Map C ABI integer code to split mode.
    #[must_use]
    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::MidSld),
            2 => Some(Self::SniExt),
            _ => None,
        }
    }
}

/// Parsed SNI byte offsets inside a TLS record's handshake payload.
struct SniOffsets {
    ext_start: usize,
    name_start: usize,
    name_len: usize,
}

fn find_sni_offsets(payload: &[u8]) -> Option<SniOffsets> {
    // Handshake header: type=0x01 (ClientHello), 3-byte big-endian length.
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let hs_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    if 4 + hs_len > payload.len() || payload.len() < 38 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // version (2) + random (32)
    let session_id_len = *payload.get(pos)? as usize;
    pos = pos.checked_add(1 + session_id_len)?;

    let cipher_suites_len =
        u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2 + cipher_suites_len)?;

    let comp_len = *payload.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;

    let exts_len = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let exts_end = pos.checked_add(exts_len)?;
    if exts_end > payload.len() {
        return None;
    }

    while pos + 4 <= exts_end {
        let ext_start = pos;
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos = pos.checked_add(4)?;
        let ext_end = pos.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == 0x0000 {
            // server_name extension: list_len (2), type (1 = host_name 0), name_len (2), name
            if ext_len < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            if 2 + list_len > ext_len {
                return None;
            }
            let entry_type = payload[pos + 2];
            if entry_type != 0x00 {
                return None;
            }
            let name_len = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
            let name_start = pos + 5;
            if name_len == 0 || name_start + name_len > ext_end {
                return None;
            }
            return Some(SniOffsets {
                ext_start,
                name_start,
                name_len,
            });
        }
        pos = ext_end;
    }
    None
}

fn midsld_split_offset(payload: &[u8], sni: &SniOffsets) -> Option<usize> {
    let name = &payload[sni.name_start..sni.name_start + sni.name_len];
    // Find the last dot to isolate the SLD label (e.g. `youtube` in `www.youtube.com`).
    let last_dot = name.iter().rposition(|&b| b == b'.')?;
    let sld_start = match name[..last_dot].iter().rposition(|&b| b == b'.') {
        Some(prev_dot) => prev_dot + 1,
        None => 0,
    };
    let sld_len = last_dot.saturating_sub(sld_start);
    if sld_len < 2 {
        return Some(sni.name_start + sni.name_len / 2);
    }
    Some(sni.name_start + sld_start + sld_len / 2)
}

/// Split a single TLS `ClientHello` record into two valid TLS records.
///
/// Returns `None` if `input` is not a complete single TLS handshake record
/// containing a valid SNI extension.
#[must_use]
pub fn split_tls_record(input: &[u8], mode: TlsRecordSplitMode) -> Option<Vec<u8>> {
    // TLS record header: 5 bytes; max record fragment size is 16,384 bytes.
    if input.len() < 5 || input.len() > 5 + 16_384 {
        return None;
    }
    let content_type = input[0];
    let ver_major = input[1];
    let ver_minor = input[2];
    if content_type != 0x16 || ver_major != 0x03 || !(0x01..=0x03).contains(&ver_minor) {
        return None;
    }
    let record_len = u16::from_be_bytes([input[3], input[4]]) as usize;
    if record_len == 0 || 5 + record_len != input.len() {
        return None;
    }

    let payload = &input[5..];
    let sni = find_sni_offsets(payload)?;
    let split_at = match mode {
        TlsRecordSplitMode::MidSld => midsld_split_offset(payload, &sni)?,
        TlsRecordSplitMode::SniExt => sni.ext_start,
    };
    if split_at == 0 || split_at >= payload.len() {
        return None;
    }

    let (first, second) = payload.split_at(split_at);
    let mut out = Vec::with_capacity(input.len() + 5);

    // Record 1
    out.extend_from_slice(&[content_type, ver_major, ver_minor]);
    out.extend_from_slice(&(u16::try_from(first.len()).ok()?).to_be_bytes());
    out.extend_from_slice(first);

    // Record 2
    out.extend_from_slice(&[content_type, ver_major, ver_minor]);
    out.extend_from_slice(&(u16::try_from(second.len()).ok()?).to_be_bytes());
    out.extend_from_slice(second);

    Some(out)
}
