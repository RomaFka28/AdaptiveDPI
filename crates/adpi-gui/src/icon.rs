//! Embedded AdaptiveDPI window and taskbar icon loader backed by `docs/assets/logo.ico`.

const LOGO_ICO: &[u8] = include_bytes!("../../../docs/assets/logo.ico");
const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Extracts a PNG-encoded icon entry from a Windows `.ico` container.
///
/// Returns the entry matching `preferred_size × preferred_size` when present,
/// or falls back to the largest valid PNG entry. In ICO directory entries, a
/// width or height byte of `0` represents `256`.
#[must_use]
pub fn extract_ico_png(ico: &[u8], preferred_size: u8) -> Option<&[u8]> {
    if ico.len() < 6 || ico[..4] != [0, 0, 1, 0] {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
    if count == 0 {
        return None;
    }

    let mut fallback: Option<(u32, &[u8])> = None;

    for i in 0..count {
        let dir_off = 6usize.checked_add(i.checked_mul(16)?)?;
        let dir_end = dir_off.checked_add(16)?;
        let entry = ico.get(dir_off..dir_end)?;
        let w = entry[0];
        let h = entry[1];
        let size = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let offset = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        let payload_end = offset.checked_add(size)?;
        let payload = ico.get(offset..payload_end)?;
        if !payload.starts_with(&PNG_MAGIC) {
            continue;
        }
        if w == preferred_size && h == preferred_size {
            return Some(payload);
        }
        let dim_w = if w == 0 { 256_u32 } else { u32::from(w) };
        let dim_h = if h == 0 { 256_u32 } else { u32::from(h) };
        let area = dim_w.saturating_mul(dim_h);
        if fallback.is_none_or(|(best, _)| area > best) {
            fallback = Some((area, payload));
        }
    }

    fallback.map(|(_, bytes)| bytes)
}

/// Decodes the official AdaptiveDPI application icon for window and taskbar display.
#[must_use]
pub fn load_app_icon() -> Option<egui::IconData> {
    let png_bytes = extract_ico_png(LOGO_ICO, 128)?;
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA);
    let mut reader = decoder.read_info().ok()?;
    let buf_size = reader.output_buffer_size()?;
    let mut rgba = vec![0u8; buf_size];
    let info = reader.next_frame(&mut rgba).ok()?;
    rgba.truncate(info.buffer_size());
    if info.color_type != png::ColorType::Rgba || info.bit_depth != png::BitDepth::Eight {
        return None;
    }
    Some(egui::IconData {
        rgba,
        width: info.width,
        height: info.height,
    })
}
