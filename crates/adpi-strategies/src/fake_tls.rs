//! Fake TLS: отправляет синтетический ClientHello как impostor-пакет.
//! Сами подделки в TCP-поток не попадают; при ненулевом `split_at` или
//! непустых `split_positions` профиль дополнительно фрагментирует настоящий
//! ClientHello.
//!
//! Необязательные модификаторы подделки (rnd, dupsid, rndsni, tcp_md5,
//! tcp_ts_up, ack_offset, ip_id_zero, badsum) меняют только синтетический
//! сегмент. Настоящий
//! пакет и его split-выходы остаются побайтово прежними, пока параметры не
//! заданы.

use adpi_model::DomainName;
use adpi_packet::{
    client_hello_info, fnv1a64, rewrite_tcp_timestamp, PacketView, TCP_FLAG_ACK, TCP_FLAG_PSH,
    TCP_MIN_HEADER_LEN,
};

use crate::plan::{self, OutPacket, TcpOverrides, TransformPlan};
use crate::split_position::TlsSplitPosition;
use crate::tls_record_split::{client_hello_record, TlsRecordSplitProfile};
use crate::{ApplyContext, ProfileError};

/// TCP option kind «end of option list».
const TCP_OPTION_EOL: u8 = 0;
/// TCP option kind «no operation», also used as padding.
const TCP_OPTION_NOP: u8 = 1;
/// TCP option kind «timestamps» (RFC 7323).
const TCP_OPTION_TIMESTAMP: u8 = 8;
/// TCP option kind «MD5 signature» (RFC 2385).
const TCP_OPTION_MD5: u8 = 19;
/// Maximum TCP option area length with a 20-byte header.
const MAX_TCP_OPTIONS_LEN: usize = 40;

/// Параметры адаптивного расчёта TTL (`auto_ttl`) от дистанции до сервера.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutoTtl {
    /// Запас в хопах, вычитаемый из оценённого расстояния до сервера (`1..=16`).
    pub delta: u8,
    /// Нижняя граница вычисленного TTL (`1..=16`).
    pub min: u8,
    /// Верхняя граница вычисленного TTL (`1..=MAX_AUTO_TTL`).
    pub max: u8,
}

/// Полный набор проверенных параметров fake TLS.
///
/// Значение передаётся в [`FakeTlsProfile::with_options`], который проверяет
/// диапазоны и взаимоисключающие поля. Отдельного парсера здесь нет: интегратор
/// заполняет структуру из уже провалидированного `StrategyConfig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeTlsOptions {
    /// SNI поддельного ClientHello.
    pub sni: DomainName,
    /// TTL поддельного пакета.
    pub ttl: u8,
    /// Сколько копий поддельного сегмента отправить.
    pub repeats: u8,
    /// Дополнительный сдвиг назад от начала сегмента.
    pub seq_offset: u32,
    /// Числовое смещение разделения реального ClientHello (0 — не делить).
    pub split_at: usize,
    /// Семантические позиции разделения реального ClientHello. Непустой
    /// список несовместим с `split_at`.
    pub split_positions: Vec<TlsSplitPosition>,
    /// Отправлять сегменты реального ClientHello в обратном порядке.
    pub disorder: bool,
    /// Перекрытие sequence между соседними сегментами (0 — без перекрытия).
    /// Требует реального split.
    pub seqovl: usize,
    /// Каждая копия получает собственный 32-байтовый client random.
    pub rnd: bool,
    /// Копия несёт session id настоящего ClientHello вместо пустого.
    pub dupsid: bool,
    /// Список имён для копий. Непустой список заменяет `sni`; имя выбирается
    /// детерминированно по пакету и номеру копии.
    pub rndsni: Vec<DomainName>,
    /// Добавить в подделку TCP MD5 option (kind 19).
    pub tcp_md5: bool,
    /// Перенести TCP timestamp (kind 8) в первую позицию опций подделки.
    pub tcp_ts_up: bool,
    /// Сдвиг ACK подделки, только при выставленном ACK.
    pub ack_offset: i32,
    /// Обнулить IPv4 Identification поддельного сегмента.
    ///
    /// Настоящий пакет не меняется: идентификатор обнуляется только у
    /// impostor-копий, чтобы DPI не связал их с потоком по IP ID.
    pub ip_id_zero: bool,
    /// Испортить TCP-контрольную сумму подделки.
    ///
    /// DPI видит сегмент, а сервер молча отбрасывает его как битый.
    pub badsum: bool,
    /// Настройки адаптивного TTL (`None` — использовать статический `ttl`).
    pub auto_ttl: Option<AutoTtl>,
    /// Сдвиг TCP Timestamp (`TSval`) подделки; отрицательное значение сдвигает
    /// метку времени назад. При `!= 0` отсутствие опции Timestamp или битая
    /// область опций уводят план в fail-open Direct.
    pub tcp_ts_offset: i32,
    /// Явный знаковый сдвиг sequence number подделки (`wrapping_add_signed`).
    /// Несовместим с `seq_offset > 0`. Значения `Some(delta)`, попадающие в
    /// окно приёма сервера, должны сочетаться с другим механизмом отбрасывания
    /// (`ttl`, `badsum`, `tcp_ts_offset`, `tcp_md5`), чтобы подделка не
    /// попала в реальный TCP-поток.
    pub tcp_seq_offset: Option<i32>,
    /// Снять флаг `TCP_FLAG_ACK` с поддельного сегмента и пропустить `ack_offset`.
    pub tcp_flags_unset_ack: bool,
}

/// Проверенные параметры fake TLS.
///
/// SNI уже нормализован `DomainName`, TTL проверен конструктором. Профиль
/// заполняется из валидированного `StrategyConfig`, отдельного парсера нет.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeTlsProfile {
    sni: DomainName,
    ttl: u8,
    repeats: u8,
    seq_offset: u32,
    split_at: usize,
    split_positions: Vec<TlsSplitPosition>,
    disorder: bool,
    seqovl: usize,
    rnd: bool,
    dupsid: bool,
    rndsni: Vec<DomainName>,
    tcp_md5: bool,
    tcp_ts_up: bool,
    ack_offset: i32,
    ip_id_zero: bool,
    badsum: bool,
    auto_ttl: Option<AutoTtl>,
    tcp_ts_offset: i32,
    tcp_seq_offset: Option<i32>,
    tcp_flags_unset_ack: bool,
}

impl FakeTlsProfile {
    /// TTL синтетического пакета по умолчанию.
    ///
    /// Низкий TTL нужен, чтобы поддельный ClientHello не дошёл до сервера, но
    /// был виден промежуточному оборудованию.
    pub const DEFAULT_TTL: u8 = 3;

    /// Максимальный допустимый TTL поддельного пакета.
    ///
    /// Подделка лежит ниже текущего сегмента, поэтому поток она не портит при
    /// любом TTL. Но каждый экземпляр, дошедший до сервера, — старый дубль, и
    /// сервер отвечает на него ACK. Восьми хопов достаточно, чтобы подделку
    /// увидело промежуточное оборудование, и при этом она обычно не доходит
    /// до сервера.
    pub const MAX_TTL: u8 = 8;

    /// Максимальный допустимый TTL при использовании `auto_ttl`.
    pub const MAX_AUTO_TTL: u8 = 32;

    /// Максимальный допустимый запас `delta` в `auto_ttl`.
    pub const MAX_AUTO_TTL_DELTA: u8 = 16;

    /// Сколько копий поддельного сегмента отправить.
    ///
    /// Одна копия теряется при перегрузке или фильтрации; промежуточное
    /// оборудование должно увидеть подделку до настоящего ClientHello.
    /// Каждая копия для получателя — старый дубль или сегмент вне окна, и он
    /// отвечает на неё ACK; серия одинаковых копий может вызвать лишний
    /// fast retransmit настоящего ClientHello. Это ожидаемая цена техники, а
    /// не свойство, которое отменяет split.
    pub const MAX_REPEATS: u8 = 8;

    /// Максимальный сдвиг назад от начала текущего сегмента.
    ///
    /// Подделка ставится целиком позади данных, ниже RCV.NXT получателя:
    /// он отбрасывает её как старый дубль и не буферизует, поэтому она не
    /// может стать данными потока даже после того, как клиент отправит больше
    /// байт. Так работает fooling «badseq».
    pub const MAX_SEQ_OFFSET: u32 = 65_535;

    /// Максимальный модуль `ack_offset`.
    pub const MAX_ACK_OFFSET: u32 = 65_535;

    /// Создаёт профиль с явным TTL.
    ///
    /// # Errors
    ///
    /// Возвращает `ProfileError::ZeroTtl` для нуля и
    /// `ProfileError::TtlTooLarge` выше `MAX_TTL`.
    pub fn new(sni: DomainName, ttl: u8) -> Result<Self, ProfileError> {
        Self::with_fooling(sni, ttl, 1, 0)
    }

    /// Создаёт профиль с повторами и сдвигом sequence.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку для нулевого или слишком большого TTL, нулевого или
    /// слишком большого числа повторов и сдвига sequence выше предела.
    pub fn with_fooling(
        sni: DomainName,
        ttl: u8,
        repeats: u8,
        seq_offset: u32,
    ) -> Result<Self, ProfileError> {
        Self::with_split(sni, ttl, repeats, seq_offset, 0)
    }

    /// Создаёт профиль с повторами, сдвигом sequence и разделением реального
    /// ClientHello (fake + split).
    ///
    /// `split_at` = 0 означает, что реальный сегмент уходит целиком.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку для недопустимых TTL, повторов, сдвига и смещения.
    pub fn with_split(
        sni: DomainName,
        ttl: u8,
        repeats: u8,
        seq_offset: u32,
        split_at: usize,
    ) -> Result<Self, ProfileError> {
        Self::with_options(FakeTlsOptions {
            sni,
            ttl,
            repeats,
            seq_offset,
            split_at,
            split_positions: Vec::new(),
            disorder: false,
            seqovl: 0,
            rnd: false,
            dupsid: false,
            rndsni: Vec::new(),
            tcp_md5: false,
            tcp_ts_up: false,
            ack_offset: 0,
            ip_id_zero: false,
            badsum: false,
            auto_ttl: None,
            tcp_ts_offset: 0,
            tcp_seq_offset: None,
            tcp_flags_unset_ack: false,
        })
    }

    /// Создаёт профиль с семантическими позициями разделения реального
    /// ClientHello.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку для пустого или слишком длинного списка позиций и
    /// недопустимых TTL, повторов или сдвига sequence.
    pub fn with_split_positions(
        sni: DomainName,
        ttl: u8,
        repeats: u8,
        seq_offset: u32,
        split_positions: Vec<TlsSplitPosition>,
    ) -> Result<Self, ProfileError> {
        if split_positions.is_empty() {
            return Err(ProfileError::SplitPositionsEmpty);
        }
        Self::with_options(FakeTlsOptions {
            sni,
            ttl,
            repeats,
            seq_offset,
            split_at: 0,
            split_positions,
            disorder: false,
            seqovl: 0,
            rnd: false,
            dupsid: false,
            rndsni: Vec::new(),
            tcp_md5: false,
            tcp_ts_up: false,
            ack_offset: 0,
            ip_id_zero: false,
            badsum: false,
            auto_ttl: None,
            tcp_ts_offset: 0,
            tcp_seq_offset: None,
            tcp_flags_unset_ack: false,
        })
    }

    /// Создаёт профиль из полного набора параметров.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку для недопустимых TTL, повторов, сдвига sequence,
    /// числового смещения, конфликта `split_at`/`split_positions`, слишком
    /// длинного списка позиций, `seqovl` больше `MAX_SEQOVL`, `seqovl` без
    /// реального split и `ack_offset` больше `MAX_ACK_OFFSET`.
    pub fn with_options(mut options: FakeTlsOptions) -> Result<Self, ProfileError> {
        if options.ttl == 0 {
            return Err(ProfileError::ZeroTtl);
        }
        if options.ttl > Self::MAX_TTL {
            return Err(ProfileError::TtlTooLarge);
        }
        if options.repeats == 0 {
            return Err(ProfileError::ZeroRepeats);
        }
        if options.repeats > Self::MAX_REPEATS {
            return Err(ProfileError::RepeatsTooLarge);
        }
        if options.seq_offset > Self::MAX_SEQ_OFFSET {
            return Err(ProfileError::SeqOffsetTooLarge);
        }
        if options.tcp_seq_offset.is_some() && options.seq_offset > 0 {
            return Err(ProfileError::SeqOffsetConflict);
        }
        if options.split_at > TlsRecordSplitProfile::MAX_SPLIT_AT {
            return Err(ProfileError::SplitTooLarge);
        }
        if !options.split_positions.is_empty() && options.split_at != 0 {
            return Err(ProfileError::SplitConflict);
        }
        if options.split_positions.len() > TlsRecordSplitProfile::MAX_SPLIT_POSITIONS {
            return Err(ProfileError::SplitPositionsTooMany);
        }
        if options.seqovl > TlsRecordSplitProfile::MAX_SEQOVL {
            return Err(ProfileError::SeqOvlTooLarge);
        }
        if options.seqovl > 0 && options.split_at == 0 && options.split_positions.is_empty() {
            return Err(ProfileError::SeqOvlWithoutSplit);
        }
        if options.ack_offset.unsigned_abs() > Self::MAX_ACK_OFFSET {
            return Err(ProfileError::AckOffsetTooLarge);
        }
        if let Some(cfg) = options.auto_ttl {
            if !(1..=Self::MAX_AUTO_TTL_DELTA).contains(&cfg.delta)
                || !(1..=16).contains(&cfg.min)
                || !(1..=Self::MAX_AUTO_TTL).contains(&cfg.max)
                || cfg.min > cfg.max
            {
                return Err(ProfileError::InvalidAutoTtl);
            }
        }
        options
            .split_positions
            .sort_by_key(|position| position.name());
        options.split_positions.dedup();

        Ok(Self {
            sni: options.sni,
            ttl: options.ttl,
            repeats: options.repeats,
            seq_offset: options.seq_offset,
            split_at: options.split_at,
            split_positions: options.split_positions,
            disorder: options.disorder,
            seqovl: options.seqovl,
            rnd: options.rnd,
            dupsid: options.dupsid,
            rndsni: options.rndsni,
            tcp_md5: options.tcp_md5,
            tcp_ts_up: options.tcp_ts_up,
            ack_offset: options.ack_offset,
            ip_id_zero: options.ip_id_zero,
            badsum: options.badsum,
            auto_ttl: options.auto_ttl,
            tcp_ts_offset: options.tcp_ts_offset,
            tcp_seq_offset: options.tcp_seq_offset,
            tcp_flags_unset_ack: options.tcp_flags_unset_ack,
        })
    }

    /// Создаёт профиль с `DEFAULT_TTL`.
    #[must_use]
    pub fn with_default_ttl(sni: DomainName) -> Self {
        Self {
            sni,
            ttl: Self::DEFAULT_TTL,
            repeats: 1,
            seq_offset: 0,
            split_at: 0,
            split_positions: Vec::new(),
            disorder: false,
            seqovl: 0,
            rnd: false,
            dupsid: false,
            rndsni: Vec::new(),
            tcp_md5: false,
            tcp_ts_up: false,
            ack_offset: 0,
            ip_id_zero: false,
            badsum: false,
            auto_ttl: None,
            tcp_ts_offset: 0,
            tcp_seq_offset: None,
            tcp_flags_unset_ack: false,
        }
    }

    /// Возвращает SNI поддельного ClientHello.
    #[must_use]
    pub const fn sni(&self) -> &DomainName {
        &self.sni
    }

    /// Возвращает TTL поддельного пакета.
    #[must_use]
    pub const fn ttl(&self) -> u8 {
        self.ttl
    }

    /// Возвращает число копий поддельного сегмента.
    #[must_use]
    pub const fn repeats(&self) -> u8 {
        self.repeats
    }

    /// Возвращает дополнительный сдвиг назад от начала сегмента.
    #[must_use]
    pub const fn seq_offset(&self) -> u32 {
        self.seq_offset
    }

    /// Возвращает смещение разделения реального ClientHello (0 — не делить).
    #[must_use]
    pub const fn split_at(&self) -> usize {
        self.split_at
    }

    /// Возвращает семантические позиции разделения реального ClientHello.
    #[must_use]
    pub fn split_positions(&self) -> &[TlsSplitPosition] {
        &self.split_positions
    }

    /// Возвращает true, когда сегменты реального ClientHello уходят в
    /// обратном порядке.
    #[must_use]
    pub const fn disorder(&self) -> bool {
        self.disorder
    }

    /// Возвращает перекрытие sequence соседних сегментов реального
    /// ClientHello.
    #[must_use]
    pub const fn seqovl(&self) -> usize {
        self.seqovl
    }

    /// Возвращает профиль реального split, который fake-шаг применяет к
    /// настоящему ClientHello.
    ///
    /// `None` означает, что реальный пакет не делится: `split_at == 0`,
    /// позиции не заданы или параметры desync несовместимы. Пересборка
    /// использует метод, чтобы взять тот же набор границ, что и одиночный
    /// сегмент, и построить куски по захваченным заголовкам.
    #[must_use]
    pub fn real_split_profile(&self) -> Option<TlsRecordSplitProfile> {
        let split = if !self.split_positions.is_empty() {
            TlsRecordSplitProfile::with_positions(self.split_positions.clone())
        } else if self.split_at == 0 {
            return None;
        } else {
            TlsRecordSplitProfile::new(self.split_at)
        };
        split
            .and_then(|split| split.with_desync(self.disorder, self.seqovl))
            .ok()
    }

    /// Возвращает true, когда каждая копия получает свой client random.
    #[must_use]
    pub const fn rnd(&self) -> bool {
        self.rnd
    }

    /// Возвращает true, когда копия повторяет session id настоящего пакета.
    #[must_use]
    pub const fn dupsid(&self) -> bool {
        self.dupsid
    }

    /// Возвращает список имён для копий; пустой список означает `sni`.
    #[must_use]
    pub fn rndsni(&self) -> &[DomainName] {
        &self.rndsni
    }

    /// Возвращает true, когда к подделке добавляется TCP MD5 option.
    #[must_use]
    pub const fn tcp_md5(&self) -> bool {
        self.tcp_md5
    }

    /// Возвращает true, когда TCP timestamp переносится в первую позицию.
    #[must_use]
    pub const fn tcp_ts_up(&self) -> bool {
        self.tcp_ts_up
    }

    /// Возвращает сдвиг ACK подделки.
    #[must_use]
    pub const fn ack_offset(&self) -> i32 {
        self.ack_offset
    }

    /// Возвращает true, когда у подделки обнуляется IPv4 Identification.
    #[must_use]
    pub const fn ip_id_zero(&self) -> bool {
        self.ip_id_zero
    }

    /// Возвращает true, когда у подделки испорчена TCP-контрольная сумма.
    #[must_use]
    pub const fn badsum(&self) -> bool {
        self.badsum
    }

    /// Возвращает параметры адаптивного TTL, если они заданы.
    #[must_use]
    pub const fn auto_ttl(&self) -> Option<AutoTtl> {
        self.auto_ttl
    }

    /// Возвращает сдвиг TCP Timestamp (`TSval`) подделки.
    #[must_use]
    pub const fn tcp_ts_offset(&self) -> i32 {
        self.tcp_ts_offset
    }

    /// Возвращает явный знаковый сдвиг sequence number подделки.
    #[must_use]
    pub const fn tcp_seq_offset(&self) -> Option<i32> {
        self.tcp_seq_offset
    }

    /// Возвращает true, когда флаг ACK снимается с поддельного сегмента.
    #[must_use]
    pub const fn tcp_flags_unset_ack(&self) -> bool {
        self.tcp_flags_unset_ack
    }

    /// Вычисляет эффективный TTL поддельного пакета для контекста потока.
    fn resolve_ttl(&self, ctx: ApplyContext) -> u8 {
        match (self.auto_ttl, ctx.server_hops) {
            (Some(cfg), Some(h)) if h > 1 => h
                .saturating_sub(cfg.delta)
                .clamp(cfg.min, cfg.max)
                .min(h - 1),
            _ => self.ttl,
        }
    }
}

/// Собирает синтетические пакеты-приманки с учётом контекста потока.
///
/// Возвращает `None`, если пакет не подходит под профиль или не удалось собрать
/// хотя бы одну подделку (вызывающий должен перейти в Direct).
pub(crate) fn build_fakes_with_context(
    profile: &FakeTlsProfile,
    packet: &PacketView<'_>,
    ctx: ApplyContext,
) -> Option<Vec<OutPacket>> {
    let tcp = packet.tcp()?;
    if plan::has_control_flags(tcp.header.flags) {
        return None;
    }
    client_hello_record(packet)?;
    let payload = packet.tcp_payload()?;
    // The real ClientHello is parsed only when dupsid needs its session id.
    // Without this parameter the fake path must stay byte-identical even for a
    // structurally valid ClientHello that carries no server_name extension.
    // If the offsets are unavailable (no server_name, malformed extension
    // block), dupsid falls back to an empty session id instead of dropping the
    // whole plan: an empty session id is valid, and the fakes stay useful.
    let session_id = if profile.dupsid() {
        client_hello_info(payload)
            .ok()
            .and_then(|info| {
                let end = info.session_id_offset.checked_add(info.session_id_len)?;
                payload.get(info.session_id_offset..end)
            })
            .unwrap_or(&[])
    } else {
        &[]
    };

    // The seed hashes the whole captured packet, so it is computed once here
    // and shared by every copy: the bytes stay identical, the hash does not run
    // once per fake.
    let seed = packet_seed(packet);
    let ttl = profile.resolve_ttl(ctx);
    let mut fake_packets = Vec::with_capacity(usize::from(profile.repeats()));
    for copy in 0..profile.repeats() {
        let random = if profile.rnd() {
            client_random_for_copy(seed, copy)
        } else {
            expand_random(seed)
        };
        // rndsni, when present, replaces the fixed SNI for every copy.
        let sni = fake_sni(profile, copy, seed);
        let fake_payload = build_client_hello(sni, random, session_id)?;
        // The fake ends below the current segment, so a compliant peer either
        // sees an old duplicate (end at or below RCV.NXT) or a segment far
        // outside the window; both are discarded and never buffered. On a fresh
        // connection those sequence numbers were never sent, so safety comes
        // from that check, not from an acknowledged range. Under u32 wrap the
        // subtraction wraps, but TCP serial arithmetic still orders the result
        // behind RCV.NXT (the distance stays far below 2^31 for
        // seq_offset <= 65535), so the peer drops it as an old duplicate. The
        // on-path equipment still parses the ClientHello. The guarantee covers
        // the first ClientHello of a flow; a later ClientHello sent while
        // earlier data is still unacknowledged is not covered by it. Placing the
        // fake in front of the data (an in-window hole) would be queued and
        // could replace real bytes.
        let seq = match profile.tcp_seq_offset() {
            Some(delta) => tcp.header.seq.wrapping_add_signed(delta),
            None => {
                let fake_len = u32::try_from(fake_payload.len()).ok()?;
                let behind = fake_len.wrapping_add(1).wrapping_add(profile.seq_offset());
                tcp.header.seq.wrapping_sub(behind)
            }
        };
        let ack = if !profile.tcp_flags_unset_ack()
            && profile.ack_offset() != 0
            && tcp.header.flags & TCP_FLAG_ACK != 0
        {
            Some(tcp.header.ack.wrapping_add_signed(profile.ack_offset()))
        } else {
            None
        };
        let flags = if profile.tcp_flags_unset_ack() {
            TCP_FLAG_PSH
        } else {
            TCP_FLAG_PSH | TCP_FLAG_ACK
        };
        let options = match fake_tcp_options(packet, profile, copy, seed) {
            FakeTcpOptions::Unchanged => None,
            FakeTcpOptions::Replace(options) => Some(options),
            FakeTcpOptions::Unrepresentable => return None,
        };
        let overrides = TcpOverrides {
            ttl: Some(ttl),
            ip_id_zero: profile.ip_id_zero(),
            badsum: profile.badsum(),
            ack,
            options: options.as_deref(),
        };
        let bytes = plan::rebuild_tcp_with(packet, seq, flags, &fake_payload, overrides)?;
        fake_packets.push(plan::fake(
            bytes,
            packet
                .addr()
                .with_impostor(true)
                .with_preserve_tcp_checksum(profile.badsum()),
        ));
    }

    (!fake_packets.is_empty()).then_some(fake_packets)
}

/// Применяет fake TLS с учётом контекста потока или возвращает Direct.
pub(crate) fn apply_with_context(
    profile: &FakeTlsProfile,
    packet: &PacketView<'_>,
    ctx: ApplyContext,
) -> TransformPlan {
    let Some(fake_packets) = build_fakes_with_context(profile, packet, ctx) else {
        return TransformPlan::direct_view(packet);
    };

    // fake,fakedsplit: the decoy is useful only when the real ClientHello is
    // also fragmented; some DPI reassembles the flow and would otherwise see
    // the blocked SNI unchanged.
    let mut plan = real_split(profile, packet);
    plan.fake_packets = fake_packets;
    plan
}

/// Строит план разделения настоящего ClientHello.
///
/// Профиль fake уже проверил `disorder`/`seqovl`; ошибка переноса в профиль
/// split остаётся fail-open и не отбрасывает подделки.
fn real_split(profile: &FakeTlsProfile, packet: &PacketView<'_>) -> TransformPlan {
    match profile.real_split_profile() {
        Some(split) => crate::tls_record_split::apply(&split, packet),
        None => TransformPlan::direct_view(packet),
    }
}

/// Выбирает имя хоста для очередной копии.
fn fake_sni(profile: &FakeTlsProfile, copy: u8, seed: u64) -> &DomainName {
    if profile.rndsni().is_empty() {
        return profile.sni();
    }
    let index = usize::try_from(copy_seed_from(seed, copy) % profile.rndsni().len() as u64)
        .unwrap_or_default();
    &profile.rndsni()[index]
}

/// Выводит ClientHello random конкретной копии из seed пакета.
///
/// FNV-1a по захваченным байтам (адреса, порты, sequence, payload) задаёт seed
/// для xorshift-развёртки: разные соединения получают разный fake random, а
/// одинаковый вход всегда даёт одинаковый план. Константный шаблон позволил бы
/// связать все fake ClientHello с одним отпечатком. Разные номера копий дают
/// разные seed, а xorshift-развёртка с умножением биективна на 64-битном
/// состоянии, поэтому весь random у двух копий одного плана различается.
fn client_random_for_copy(seed: u64, copy: u8) -> [u8; 32] {
    expand_random(copy_seed_from(seed, copy))
}

/// FNV-1a по полным байтам пакета.
fn packet_seed(packet: &PacketView<'_>) -> u64 {
    let mut state = fnv1a64(packet.bytes());
    if state == 0 {
        state = 0x9e37_79b9_7f4a_7c15;
    }
    state
}

/// Смешивает seed пакета с номером копии.
fn copy_seed_from(seed: u64, copy: u8) -> u64 {
    seed ^ (u64::from(copy) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Разворачивает 64-битное состояние в 32 байта.
///
/// Xorshift переводит ноль в ноль, поэтому нулевой seed (например, после xor
/// в copy_seed или fake_md5_digest) заменяется ненулевой константой: иначе
/// random и MD5 digest были бы полностью нулевыми.
pub(crate) fn expand_random(mut state: u64) -> [u8; 32] {
    if state == 0 {
        state = 0x9e37_79b9_7f4a_7c15;
    }
    let mut random = [0_u8; 32];
    for chunk in random.as_chunks_mut::<8>().0 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let value = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        chunk.copy_from_slice(&value.to_le_bytes());
    }
    random
}

/// Собирает минимальный корректный TLS ClientHello с указанным SNI.
pub(crate) fn build_client_hello(
    sni: &DomainName,
    random: [u8; 32],
    session_id: &[u8],
) -> Option<Vec<u8>> {
    let name = sni.as_str().as_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(u8::try_from(session_id.len()).ok()?);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);

    let mut extensions = Vec::new();
    let server_name_list_len = 1_usize.checked_add(2)?.checked_add(name.len())?;
    extensions.extend_from_slice(&[0x00, 0x00]);
    extensions.extend_from_slice(&u16::try_from(2 + server_name_list_len).ok()?.to_be_bytes());
    extensions.extend_from_slice(&u16::try_from(server_name_list_len).ok()?.to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&u16::try_from(name.len()).ok()?.to_be_bytes());
    extensions.extend_from_slice(name);
    extensions.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    body.extend_from_slice(&u16::try_from(extensions.len()).ok()?.to_be_bytes());
    body.extend_from_slice(&extensions);

    let handshake_len = u32::try_from(body.len()).ok()?;
    let mut handshake = Vec::new();
    handshake.push(0x01);
    handshake.extend_from_slice(&handshake_len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let record_len = u16::try_from(handshake.len()).ok()?;
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&record_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    Some(record)
}

/// Результат построения TCP-опций подделки.
enum FakeTcpOptions {
    /// Оставить захваченную область опций без изменений.
    Unchanged,
    /// Заменить область опций этими выровненными байтами.
    Replace(Vec<u8>),
    /// `tcp_md5` запрошен, но MD5 option не помещается даже после снятия
    /// хвостового NOP-паддинга: fake-путь обязан уйти в Direct, а не молча
    /// отбросить параметр.
    Unrepresentable,
}

/// Возвращает опции TCP для подделки.
///
/// Вызывается только при включённом `tcp_md5`, `tcp_ts_up` или
/// `tcp_ts_offset != 0`. При выключенных параметрах (и при отсутствии
/// timestamp для `tcp_ts_up`) заголовок копируется побайтово, как раньше.
/// Если `tcp_md5` не помещается в 40-байтовую область или `tcp_ts_offset != 0`
/// не находит корректную опцию timestamp, результат —
/// [FakeTcpOptions::Unrepresentable].
fn fake_tcp_options(
    packet: &PacketView<'_>,
    profile: &FakeTlsProfile,
    copy: u8,
    seed: u64,
) -> FakeTcpOptions {
    if !profile.tcp_md5() && !profile.tcp_ts_up() && profile.tcp_ts_offset() == 0 {
        return FakeTcpOptions::Unchanged;
    }
    let Some(tcp) = packet.tcp() else {
        return if profile.tcp_md5() || profile.tcp_ts_offset() != 0 {
            FakeTcpOptions::Unrepresentable
        } else {
            FakeTcpOptions::Unchanged
        };
    };
    let tcp_start = usize::from(packet.ipv4().header_len);
    let Some(options_start) = tcp_start.checked_add(TCP_MIN_HEADER_LEN) else {
        return if profile.tcp_md5() || profile.tcp_ts_offset() != 0 {
            FakeTcpOptions::Unrepresentable
        } else {
            FakeTcpOptions::Unchanged
        };
    };
    let Some(options_end) = tcp_start.checked_add(usize::from(tcp.header.header_len)) else {
        return if profile.tcp_md5() || profile.tcp_ts_offset() != 0 {
            FakeTcpOptions::Unrepresentable
        } else {
            FakeTcpOptions::Unchanged
        };
    };
    let Some(original) = packet.bytes().get(options_start..options_end) else {
        return if profile.tcp_md5() || profile.tcp_ts_offset() != 0 {
            FakeTcpOptions::Unrepresentable
        } else {
            FakeTcpOptions::Unchanged
        };
    };

    let mut options = original.to_vec();
    let mut changed = false;
    if profile.tcp_ts_offset() != 0 {
        let Some(rewritten) = rewrite_tcp_timestamp(&options, profile.tcp_ts_offset()) else {
            return FakeTcpOptions::Unrepresentable;
        };
        options = rewritten;
        changed = true;
    }
    if profile.tcp_ts_up() {
        if let Some(reordered) = move_timestamp_first(&options) {
            if reordered != options {
                options = reordered;
                changed = true;
            }
        }
    }
    if profile.tcp_md5() {
        let digest = fake_md5_digest(seed, copy);
        let Some(appended) = append_md5_option(&options, digest) else {
            return FakeTcpOptions::Unrepresentable;
        };
        options = appended;
        changed = true;
    }
    if changed {
        FakeTcpOptions::Replace(options)
    } else {
        FakeTcpOptions::Unchanged
    }
}

/// Переносит timestamp option в первую позицию, сохраняя остальные опции.
///
/// Возвращает None, когда timestamp уже первый, отсутствует или опции
/// разобрать нельзя: тогда fake header остаётся без изменений.
fn move_timestamp_first(options: &[u8]) -> Option<Vec<u8>> {
    let logical = logical_options(options)?;
    let spans = option_spans(logical)?;
    let index = spans
        .iter()
        .position(|(start, _)| logical.get(*start) == Some(&TCP_OPTION_TIMESTAMP))?;
    if index == 0 {
        return None;
    }
    let (start, end) = *spans.get(index)?;
    let mut reordered = Vec::with_capacity(logical.len());
    reordered.extend_from_slice(logical.get(start..end)?);
    reordered.extend_from_slice(logical.get(..start)?);
    reordered.extend_from_slice(logical.get(end..)?);
    Some(pad_options(reordered))
}

/// Добавляет TCP MD5 option и выравнивает область опций.
///
/// Сначала снимает хвостовой NOP-паддинг: это чистая заглушка, и без неё MD5
/// option помещается в уже заполненную область. Если места всё равно нет,
/// возвращает None — вызывающий обязан уйти в Direct, а не отбросить параметр.
fn append_md5_option(options: &[u8], digest: [u8; 16]) -> Option<Vec<u8>> {
    let logical = logical_options(options)?;
    let mut spans = option_spans(logical)?;
    while let Some(&(start, end)) = spans.last() {
        if end - start == 1 && logical.get(start) == Some(&TCP_OPTION_NOP) {
            spans.pop();
        } else {
            break;
        }
    }
    let trimmed_len = spans.last().map_or(0, |&(_, end)| end);
    let mut extended = logical.get(..trimmed_len)?.to_vec();
    extended.push(TCP_OPTION_MD5);
    extended.push(18);
    extended.extend_from_slice(&digest);
    let padded = pad_options(extended);
    (padded.len() <= MAX_TCP_OPTIONS_LEN).then_some(padded)
}

/// Возвращает опции до EOL, разбирая длины, а не байты.
///
/// Нулевой байт внутри значения опции (например, младшие байты timestamp) не
/// является EOL: границы задаёт поле длины. None означает повреждённую область,
/// которую нельзя перестраивать.
fn logical_options(options: &[u8]) -> Option<&[u8]> {
    let mut offset = 0_usize;
    while offset < options.len() {
        match *options.get(offset)? {
            TCP_OPTION_EOL => return options.get(..offset),
            TCP_OPTION_NOP => offset += 1,
            _ => {
                let length = usize::from(*options.get(offset.checked_add(1)?)?);
                if length < 2 {
                    return None;
                }
                let end = offset.checked_add(length)?;
                if end > options.len() {
                    return None;
                }
                offset = end;
            }
        }
    }
    options.get(..offset)
}

/// Разбирает область опций до EOL на пары (начало, конец).
fn option_spans(options: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut spans = Vec::new();
    let mut offset = 0_usize;
    while offset < options.len() {
        match *options.get(offset)? {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => {
                spans.push((offset, offset + 1));
                offset += 1;
            }
            _ => {
                let length = usize::from(*options.get(offset.checked_add(1)?)?);
                if length < 2 {
                    return None;
                }
                let end = offset.checked_add(length)?;
                if end > options.len() {
                    return None;
                }
                spans.push((offset, end));
                offset = end;
            }
        }
    }
    Some(spans)
}

/// Дополняет область опций NOP-байтами до кратности четырём.
fn pad_options(mut options: Vec<u8>) -> Vec<u8> {
    while !options.len().is_multiple_of(4) {
        options.push(TCP_OPTION_NOP);
    }
    options
}

/// Детерминированный 16-байтовый digest для TCP MD5 option.
///
/// Ключа нет: RFC 2385 здесь не аутентифицирует сегмент, а заполняет опцию
/// стабильным значением, зависящим от захваченного пакета и номера копии.
/// Новая криптографическая зависимость для этого не нужна.
fn fake_md5_digest(seed: u64, copy: u8) -> [u8; 16] {
    let random = expand_random(copy_seed_from(seed, copy) ^ 0x6d64_3573_0000_0001);
    let mut digest = [0_u8; 16];
    digest.copy_from_slice(&random[..16]);
    digest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forced_zero_seed_never_expands_to_zero_bytes() {
        let random = expand_random(0);
        assert_ne!(random, [0_u8; 32]);
        assert!(
            random.iter().any(|byte| *byte != 0),
            "zero seed must not produce an all-zero random"
        );
    }

    #[test]
    fn append_md5_preserves_option_value_ending_with_nop_byte() {
        let digest = [0xaa; 16];

        // Window Scale option [kind=3, len=3, shift=1]: trailing 0x01 is data, not NOP.
        let ws_only = [3_u8, 3, 1];
        let out = append_md5_option(&ws_only, digest).expect("fits with MD5 option");
        assert_eq!(&out[..5], &[3, 3, 1, TCP_OPTION_MD5, 18]);
        assert_eq!(&out[5..21], &digest);
        assert_eq!(out.len() % 4, 0);

        // Window Scale followed by two real NOP padding bytes: only the NOP spans are stripped.
        let ws_padded = [3_u8, 3, 1, TCP_OPTION_NOP, TCP_OPTION_NOP];
        let out_padded = append_md5_option(&ws_padded, digest).expect("fits with MD5 option");
        assert_eq!(out_padded, out);
    }

    fn base_options(auto_ttl: Option<AutoTtl>) -> FakeTlsOptions {
        FakeTlsOptions {
            sni: DomainName::parse("decoy.example").expect("domain"),
            ttl: 3,
            repeats: 1,
            seq_offset: 0,
            split_at: 0,
            split_positions: Vec::new(),
            disorder: false,
            seqovl: 0,
            rnd: false,
            dupsid: false,
            rndsni: Vec::new(),
            tcp_md5: false,
            tcp_ts_up: false,
            ack_offset: 0,
            ip_id_zero: false,
            badsum: false,
            auto_ttl,
            tcp_ts_offset: 0,
            tcp_seq_offset: None,
            tcp_flags_unset_ack: false,
        }
    }

    #[test]
    fn resolve_ttl_respects_boundaries_and_server_hops_invariant() {
        let profile = FakeTlsProfile::with_options(base_options(Some(AutoTtl {
            delta: 2,
            min: 5,
            max: 12,
        })))
        .expect("valid auto_ttl");
        assert_eq!(
            profile.resolve_ttl(ApplyContext {
                server_hops: None,
                injector_hops: None,
            }),
            3
        );
        assert_eq!(
            profile.resolve_ttl(ApplyContext {
                server_hops: Some(1),
                injector_hops: None,
            }),
            3
        );
        assert_eq!(
            profile.resolve_ttl(ApplyContext {
                server_hops: Some(2),
                injector_hops: None,
            }),
            1
        );

        let standard = FakeTlsProfile::with_options(base_options(Some(AutoTtl {
            delta: 2,
            min: 2,
            max: 12,
        })))
        .expect("valid auto_ttl");
        assert_eq!(
            standard.resolve_ttl(ApplyContext {
                server_hops: Some(14),
                injector_hops: None,
            }),
            12
        );

        let high_max = FakeTlsProfile::with_options(base_options(Some(AutoTtl {
            delta: 2,
            min: 2,
            max: 32,
        })))
        .expect("valid auto_ttl");
        assert_eq!(
            high_max.resolve_ttl(ApplyContext {
                server_hops: Some(40),
                injector_hops: None,
            }),
            32
        );
    }
}
