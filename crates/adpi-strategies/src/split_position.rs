//! Семантические точки разделения внутри TLS ClientHello.
//!
//! Смещения в этом модуле абсолютные: они отсчитываются от начала TCP payload,
//! то есть от первого байта TLS-записи, а не от начала записи или расширения.
//! Такое смещение напрямую задаёт границу TCP-сегмента.

use adpi_packet::{fnv1a64, ClientHelloInfo};

/// Базовая семантическая точка разделения ClientHello.
///
/// Значение приходит из проверенного профиля; строковое имя разбирает
/// конфигурация, а не стратегия.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SplitBase {
    /// Первый байт имени хоста в расширении server_name.
    Sni,
    /// Первый байт данных расширения `server_name` (сразу после 4-байтового
    /// заголовка расширения `[0x00, 0x00, ext_len_hi, ext_len_lo]`).
    SniExt,
    /// Первый байт имени хоста в расширении `server_name` (псевдоним для
    /// явного позиционирования относительно `host`).
    Host,
    /// Первый байт метки второго уровня (second-level domain label).
    ///
    /// Без PSL-зависимости метка определяется детерминированно: берётся
    /// предпоследняя метка имени (перед последней, считающейся зоной). Для
    /// `www.youtube.com` это `youtube`, для `discord.com` — `discord`,
    /// для `x.com` — односимвольная `x`.
    Sld,
    /// Середина метки второго уровня.
    ///
    /// Точка внутри такой метки равна `start + len / 2` (целочисленное
    /// деление), поэтому для метки длины 1 это её первый байт. У имени из
    /// одной метки используется она сама. Многокомпонентные зоны (`co.uk`)
    /// не распознаются: выбранная метка остаётся детерминированной, но может
    /// оказаться частью зоны.
    MidSld,
    /// Байт сразу после последнего байта имени хоста.
    EndHost,
}

impl SplitBase {
    /// Имена базовых точек, которые принимает конфигурация.
    pub const NAMES: [&'static str; 6] = ["sni", "sniext", "host", "sld", "midsld", "endhost"];

    /// Разбирает имя базовой точки.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "sni" => Some(Self::Sni),
            "sniext" => Some(Self::SniExt),
            "host" => Some(Self::Host),
            "sld" => Some(Self::Sld),
            "midsld" => Some(Self::MidSld),
            "endhost" => Some(Self::EndHost),
            _ => None,
        }
    }

    /// Возвращает имя базовой точки.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sni => "sni",
            Self::SniExt => "sniext",
            Self::Host => "host",
            Self::Sld => "sld",
            Self::MidSld => "midsld",
            Self::EndHost => "endhost",
        }
    }

    /// Переводит базовую точку в абсолютное смещение TCP payload.
    fn resolve(self, payload: &[u8], info: &ClientHelloInfo) -> Option<usize> {
        match self {
            Self::Sni | Self::Host => Some(info.host_name_offset),
            Self::SniExt => Some(info.sni_ext_offset),
            Self::Sld => {
                let (start, _) = sld_label(payload, info)?;
                info.host_name_offset.checked_add(start)
            }
            Self::MidSld => mid_sld_offset(payload, info),
            Self::EndHost => info.host_name_offset.checked_add(info.host_name_len),
        }
    }
}

/// Семантическая точка разделения ClientHello с необязательным сдвигом.
///
/// Сдвиг задаётся в конфигурации суффиксом: `sld+3`, `midsld-1`,
/// `endhost-1`. Модуль сдвига ограничен [`Self::MAX_DELTA`], чтобы опечатка
/// не уводила границу далеко за пределы имени. Итоговое смещение обязано
/// оставлять данные по обе стороны payload, иначе план уходит в Direct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TlsSplitPosition {
    base: SplitBase,
    delta: i16,
}

impl TlsSplitPosition {
    /// Позиция без сдвига: первый байт имени хоста.
    pub const SNI: Self = Self {
        base: SplitBase::Sni,
        delta: 0,
    };
    /// Позиция без сдвига: первый байт данных расширения `server_name`.
    pub const SNI_EXT: Self = Self {
        base: SplitBase::SniExt,
        delta: 0,
    };
    /// Позиция без сдвига: первый байт имени хоста (`host`).
    pub const HOST: Self = Self {
        base: SplitBase::Host,
        delta: 0,
    };
    /// Позиция без сдвига: первый байт метки второго уровня.
    pub const SLD: Self = Self {
        base: SplitBase::Sld,
        delta: 0,
    };
    /// Позиция без сдвига: середина метки второго уровня.
    pub const MID_SLD: Self = Self {
        base: SplitBase::MidSld,
        delta: 0,
    };
    /// Позиция без сдвига: байт сразу после имени хоста.
    pub const END_HOST: Self = Self {
        base: SplitBase::EndHost,
        delta: 0,
    };

    /// Максимальный модуль сдвига относительно базовой точки.
    pub const MAX_DELTA: u16 = 64;

    /// Разбирает имя параметра конфигурации вида `midsld-1`.
    ///
    /// Возвращает None для неизвестной базы, пустого или нечислового сдвига и
    /// сдвига больше [`Self::MAX_DELTA`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        let (base_name, delta) = match name.split_once('+') {
            Some((head, tail)) => (head, parse_delta(tail, 1)?),
            None => match name.split_once('-') {
                Some((head, tail)) => (head, parse_delta(tail, -1)?),
                None => (name, 0),
            },
        };
        let base = SplitBase::from_name(base_name)?;
        Some(Self { base, delta })
    }

    /// Возвращает имя параметра конфигурации.
    #[must_use]
    pub fn name(self) -> String {
        match self.delta {
            0 => self.base.name().to_owned(),
            delta => format!("{}{delta:+}", self.base.name()),
        }
    }

    /// Возвращает базовую точку без сдвига.
    #[must_use]
    pub const fn base(self) -> SplitBase {
        self.base
    }

    /// Возвращает сдвиг относительно базовой точки.
    #[must_use]
    pub const fn delta(self) -> i16 {
        self.delta
    }

    /// Переводит точку в абсолютное смещение TCP payload.
    ///
    /// Возвращает None, когда точка не оставляет данных по обе стороны
    /// (смещение 0 или не меньше длины payload): такой план обязан уйти в
    /// Direct, как и при инертном числовом split_offset.
    pub(crate) fn resolve(self, payload: &[u8], info: &ClientHelloInfo) -> Option<usize> {
        let base = self.base.resolve(payload, info)?;
        let position = if self.delta >= 0 {
            base.checked_add(usize::try_from(self.delta).ok()?)?
        } else {
            base.checked_sub(usize::try_from(-i32::from(self.delta)).ok()?)?
        };
        (position > 0 && position < payload.len()).then_some(position)
    }
}

/// Разбирает десятичный модуль сдвига с явным знаком.
fn parse_delta(text: &str, sign: i16) -> Option<i16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let magnitude: i16 = text.parse().ok()?;
    let delta = magnitude.checked_mul(sign)?;
    (delta.unsigned_abs() <= TlsSplitPosition::MAX_DELTA).then_some(delta)
}

/// Возвращает смещение и длину метки второго уровня внутри имени хоста.
fn sld_label(payload: &[u8], info: &ClientHelloInfo) -> Option<(usize, usize)> {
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
    Some((label_start, label_len))
}

/// Возвращает абсолютное смещение середины second-level метки.
fn mid_sld_offset(payload: &[u8], info: &ClientHelloInfo) -> Option<usize> {
    let (label_start, label_len) = sld_label(payload, info)?;
    info.host_name_offset
        .checked_add(label_start)?
        .checked_add(label_len / 2)
}

/// Разрешает набор семантических позиций в абсолютные смещения.
///
/// При `randomize` граница `sni` сдвигается в детерминированную точку между
/// началом имени и серединой second-level метки. Seed считается по байтам
/// ClientHello, поэтому одни и те же байты дают один и тот же план и в
/// single-segment пути, и в hold-and-rewrite release.
pub(crate) fn resolve_positions(
    payload: &[u8],
    info: &ClientHelloInfo,
    positions: &[TlsSplitPosition],
    randomize: bool,
) -> Option<Vec<usize>> {
    let seed = if randomize { payload_seed(payload) } else { 0 };
    let mut splits = Vec::with_capacity(positions.len());
    for position in positions {
        let mut offset = position.resolve(payload, info)?;
        if randomize && *position == TlsSplitPosition::SNI {
            offset = randomized_sni_offset(payload, info, seed).unwrap_or(offset);
        }
        splits.push(offset);
    }
    splits.sort_unstable();
    splits.dedup();
    (!splits.is_empty()).then_some(splits)
}

/// FNV-1a по полному payload TLS-записи ClientHello.
fn payload_seed(payload: &[u8]) -> u64 {
    fnv1a64(payload)
}

/// Возвращает точку в `[sni_start, mid_sld)`.
///
/// Для односимвольной SLD диапазон пуст: остаётся штатная граница `sni`.
fn randomized_sni_offset(payload: &[u8], info: &ClientHelloInfo, seed: u64) -> Option<usize> {
    let sni = info.host_name_offset;
    let mid = mid_sld_offset(payload, info)?;
    let span = mid.checked_sub(sni)?;
    if span <= 1 {
        return Some(sni);
    }
    let span = u64::try_from(span).ok()?;
    let delta = usize::try_from(seed % span).ok()?;
    sni.checked_add(delta)
}
