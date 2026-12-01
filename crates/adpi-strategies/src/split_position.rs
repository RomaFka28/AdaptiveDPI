//! Семантические точки разделения внутри TLS ClientHello.
//!
//! Смещения в этом модуле абсолютные: они отсчитываются от начала TCP payload,
//! то есть от первого байта TLS-записи, а не от начала записи или расширения.
//! Такое смещение напрямую задаёт границу TCP-сегмента.

use adpi_packet::ClientHelloInfo;

/// Семантическая точка разделения ClientHello.
///
/// Значение приходит из проверенного профиля; строковое имя разбирает
/// конфигурация, а не стратегия.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsSplitPosition {
    /// Первый байт имени хоста в расширении server_name.
    Sni,
    /// Середина метки второго уровня (second-level domain label).
    ///
    /// Без PSL-зависимости метка определяется детерминированно: берётся
    /// предпоследняя метка имени (перед последней, считающейся зоной). Для
    /// `www.youtube.com` это `youtube`, для `discord.com` — `discord`,
    /// для `x.com` — односимвольная `x`. Точка внутри такой метки равна
    /// `start + len / 2` (целочисленное деление), поэтому для метки длины 1
    /// это её первый байт. У имени из одной метки используется она сама.
    /// Многокомпонентные зоны (`co.uk`) не распознаются: выбранная метка
    /// остаётся детерминированной, но может оказаться частью зоны.
    MidSld,
    /// Байт сразу после последнего байта имени хоста.
    EndHost,
}

impl TlsSplitPosition {
    /// Имена, которые принимает конфигурация.
    pub const NAMES: [&'static str; 3] = ["sni", "midsld", "endhost"];

    /// Разбирает имя параметра конфигурации.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "sni" => Some(Self::Sni),
            "midsld" => Some(Self::MidSld),
            "endhost" => Some(Self::EndHost),
            _ => None,
        }
    }

    /// Возвращает имя параметра конфигурации.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sni => "sni",
            Self::MidSld => "midsld",
            Self::EndHost => "endhost",
        }
    }

    /// Переводит точку в абсолютное смещение TCP payload.
    ///
    /// Возвращает None, когда точка не оставляет данных по обе стороны
    /// (смещение 0 или не меньше длины payload): такой план обязан уйти в
    /// Direct, как и при инертном числовом split_offset.
    pub(crate) fn resolve(self, payload: &[u8], info: &ClientHelloInfo) -> Option<usize> {
        let position = match self {
            Self::Sni => info.host_name_offset,
            Self::EndHost => info.host_name_offset.checked_add(info.host_name_len)?,
            Self::MidSld => mid_sld_offset(payload, info)?,
        };
        (position > 0 && position < payload.len()).then_some(position)
    }
}

/// Возвращает абсолютное смещение середины second-level метки.
fn mid_sld_offset(payload: &[u8], info: &ClientHelloInfo) -> Option<usize> {
    let end = info.host_name_offset.checked_add(info.host_name_len)?;
    let host = payload.get(info.host_name_offset..end)?;
    // One trailing dot is a valid presentation form; it does not add a label.
    let host = host.strip_suffix(b".").unwrap_or(host);

    // Keep only the last two labels without allocating. The label closed just
    // before the final one is the SLD candidate; a single-label host falls back
    // to its only label.
    let mut closed: Option<(usize, usize)> = None;
    let mut label_start = 0_usize;
    for (index, byte) in host.iter().enumerate() {
        if *byte == b'.' {
            closed = Some((label_start, index - label_start));
            label_start = index + 1;
        }
    }
    let previous = closed;
    let last = Some((label_start, host.len() - label_start));

    let (label_start, label_len) = previous.or(last)?;
    if label_len == 0 {
        return None;
    }
    info.host_name_offset
        .checked_add(label_start)?
        .checked_add(label_len / 2)
}
