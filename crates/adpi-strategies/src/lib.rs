//! Детерминированные чистые преобразования пакетов для AdaptiveDPI.
//!
//! Крейт не открывает сокеты, не запускает потоки и не работает с драйвером:
//! каждая стратегия строит `TransformPlan` из уже разобранного пакета.
//! Стратегии меняют только IPv4/TCP-байты и всегда оставляют путь fail-open:
//! при ошибке или неподдерживаемом пакете план отправляет исходные байты.
//!
//! Параметры стратегий приходят только из проверенных типов профилей этого
//! крейта; текстовый конфиг разбирает `adpi-config`, а не стратегии.

#![forbid(unsafe_code)]

pub mod composite;
pub mod direct;
pub mod fake_tls;
pub mod hostfakesplit;
pub mod ipfrag;
pub mod mss;
pub mod plan;
pub mod quic_fake;
pub mod seqovl_pattern;
pub mod split_position;
pub mod syndata;
pub mod tcp_split;
pub mod tls_record_split;
pub mod udplen;
pub mod voice_fake;
pub mod wssize;

use std::fmt;

use adpi_model::{PacketAddr, StrategyId};
use adpi_packet::PacketView;

pub use composite::CompositeProfile;
pub use fake_tls::{
    build_browser_tls13_client_hello, AutoTtl, FakeClientHelloTemplate, FakeTlsOptions,
    FakeTlsProfile,
};
pub use hostfakesplit::{HostFakeSplitOptions, HostFakeSplitProfile};
pub use ipfrag::IpFragProfile;
pub use plan::{OutPacket, OutPacketKind, TransformPlan};
pub use quic_fake::QuicFakeProfile;
pub use seqovl_pattern::SeqOvlPattern;
pub use split_position::TlsSplitPosition;
pub use syndata::{SynDataPayload, SynDataProfile};
pub use tcp_split::TcpSplitProfile;
pub use tls_record_split::TlsRecordSplitProfile;
pub use udplen::UdpLenProfile;
pub use voice_fake::{VoiceFakeMode, VoiceFakeProfile};

/// Ошибка проверки параметров профиля стратегии.
///
/// Профили создаются только через падающие конструкторы, поэтому
/// преобразование никогда не получает заведомо некорректное значение.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileError {
    /// Смещение разделения равно нулю.
    ZeroSplit,
    /// Смещение разделения больше максимума профиля.
    SplitTooLarge,
    /// TTL поддельного пакета равен нулю.
    ZeroTtl,
    /// TTL поддельного пакета больше `FakeTlsProfile::MAX_TTL`.
    TtlTooLarge,
    /// Число копий поддельного сегмента равно нулю.
    ZeroRepeats,
    /// Число копий больше `FakeTlsProfile::MAX_REPEATS`.
    RepeatsTooLarge,
    /// Сдвиг sequence больше `FakeTlsProfile::MAX_SEQ_OFFSET`.
    SeqOffsetTooLarge,
    /// Список семантических позиций пуст.
    SplitPositionsEmpty,
    /// Семантических позиций больше `TlsRecordSplitProfile::MAX_SPLIT_POSITIONS`.
    SplitPositionsTooMany,
    /// Одновременно заданы числовое смещение и семантические позиции.
    SplitConflict,
    /// Перекрытие sequence больше `TlsRecordSplitProfile::MAX_SEQOVL`.
    SeqOvlTooLarge,
    /// Перекрытие sequence задано без реального split.
    SeqOvlWithoutSplit,
    /// `ack_offset` больше `FakeTlsProfile::MAX_ACK_OFFSET` по модулю.
    AckOffsetTooLarge,
    /// Опция рандомизации сплита требует семантической позиции `sni`.
    RandomizeWithoutSni,
    /// Композиция не содержит ни одного шага.
    EmptyComposite,
    /// Fake-шаг несёт параметры реального split.
    FakeStepHasSplit,
    /// Параметры адаптивного TTL (`auto_ttl`) выходят за допустимые границы.
    InvalidAutoTtl,
    /// Параметры `hostfakesplit` выходят за допустимые границы.
    InvalidHostFakeSplit,
    /// Выбран шаблон `seqovl_pattern != real` при `seqovl == 0`.
    SeqOvlPatternWithoutSeqOvl,
    /// Одновременно заданы `tcp_seq_offset` и `seq_offset > 0`.
    SeqOffsetConflict,
    /// Недопустимые параметры IPv4-фрагментации (`ipfrag`).
    InvalidIpFrag,
    /// Недопустимые параметры UDP-паддинга (`udplen`).
    InvalidUdpLen,
    /// Недопустимые параметры `syndata` (`payload_len` или `max_mtu`).
    InvalidSynData,
    /// Недопустимая задержка `voice_fake` (`delay_ms`).
    InvalidVoiceDelay,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::ZeroSplit => "split offset must be greater than zero",
            Self::SplitTooLarge => "split offset is larger than the profile maximum",
            Self::ZeroTtl => "fake packet TTL must be greater than zero",
            Self::TtlTooLarge => "fake packet TTL is larger than the profile maximum",
            Self::ZeroRepeats => "fake packet repeats must be greater than zero",
            Self::RepeatsTooLarge => "fake packet repeats are larger than the profile maximum",
            Self::SeqOffsetTooLarge => {
                "fake packet sequence offset is larger than the profile maximum"
            }
            Self::SplitPositionsEmpty => "split positions must not be empty",
            Self::SplitPositionsTooMany => "split positions are more than the profile maximum",
            Self::SplitConflict => "split offset and split positions are mutually exclusive",
            Self::SeqOvlTooLarge => "sequence overlap is larger than the profile maximum",
            Self::SeqOvlWithoutSplit => {
                "sequence overlap requires a split offset or split positions"
            }
            Self::AckOffsetTooLarge => "fake packet ACK offset is larger than the profile maximum",
            Self::RandomizeWithoutSni => "split randomization requires the sni split position",
            Self::EmptyComposite => "a composite profile requires at least one step",
            Self::FakeStepHasSplit => {
                "the fake step must not carry split parameters; add a split step instead"
            }
            Self::InvalidAutoTtl => "auto_ttl parameters are out of valid bounds",
            Self::InvalidHostFakeSplit => "hostfakesplit parameters are out of valid bounds",
            Self::SeqOvlPatternWithoutSeqOvl => {
                "seqovl_pattern requires seqovl greater than zero when not set to real"
            }
            Self::SeqOffsetConflict => "tcp_seq_offset and seq_offset > 0 are mutually exclusive",
            Self::InvalidIpFrag => "ipfrag requires a valid TCP or UDP split offset",
            Self::InvalidUdpLen => "udplen increment or max_mtu is out of valid bounds",
            Self::InvalidSynData => "syndata payload_len or max_mtu is out of valid bounds",
            Self::InvalidVoiceDelay => "voice fake delay_ms is out of bounds or invalid for mode",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ProfileError {}

/// Контекст применения стратегии для конкретного соединения.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyContext {
    /// Оценённая дистанция до сервера в хопах (если известна).
    pub server_hops: Option<u8>,
    /// Оценённая дистанция до инжектора/DPI в хопах (если известна).
    pub injector_hops: Option<u8>,
}

/// Профиль стратегии с уже проверенными параметрами.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StrategyProfile {
    /// Пакет не меняется.
    Direct,
    /// ClientHello делится внутри первой TLS-записи.
    TlsRecordSplit(TlsRecordSplitProfile),
    /// TCP payload TLS ClientHello или HTTP request head делится по смещению.
    TcpSplit(TcpSplitProfile),
    /// Добавляется синтетический ClientHello с impostor-меткой; профиль может
    /// также фрагментировать настоящий ClientHello (`split_at != 0`).
    FakeTls(FakeTlsProfile),
    /// Типизированная композиция шагов `fake` и/или `split`.
    Composite(CompositeProfile),
    /// Разделение вокруг SNI-хоста с перемежением поддельных сегментов хоста.
    HostFakeSplit(HostFakeSplitProfile),
    /// Опциональная IPv4-фрагментация TCP-сегмента или UDP-дейтаграммы.
    IpFrag(IpFragProfile),
    /// Опциональный паддинг длины UDP-дейтаграммы.
    UdpLen(UdpLenProfile),
    /// Опциональная приманка на чистом клиентском TCP `SYN`.
    SynData(SynDataProfile),
}

/// Одна стратегия: стабильный идентификатор и проверенный профиль.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Strategy {
    /// Идентификатор из конфигурации и аудита.
    pub id: StrategyId,
    /// Профиль, определяющий преобразование.
    pub profile: StrategyProfile,
    /// Опциональное ограничение TCP Window Size (`wssize`) на реальных выходах.
    pub window_size: Option<u16>,
}

impl Strategy {
    /// Создаёт стратегию из идентификатора и профиля.
    #[must_use]
    pub fn new(id: StrategyId, profile: StrategyProfile) -> Self {
        Self {
            id,
            profile,
            window_size: None,
        }
    }

    /// Задаёт опциональное ограничение TCP Window Size (`wssize`).
    #[must_use]
    pub fn with_window_size(mut self, window_size: Option<u16>) -> Self {
        self.window_size = window_size;
        self
    }

    /// Создаёт стратегию Direct с идентификатором `direct`.
    #[must_use]
    pub fn direct() -> Self {
        Self::new(StrategyId::new("direct"), StrategyProfile::Direct)
    }

    /// Создаёт стратегию TLS record split.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку профиля для нулевого или слишком большого смещения.
    pub fn tls_record_split(id: StrategyId, split_at: usize) -> Result<Self, ProfileError> {
        Ok(Self::new(
            id,
            StrategyProfile::TlsRecordSplit(TlsRecordSplitProfile::new(split_at)?),
        ))
    }

    /// Создаёт стратегию TLS record split по семантическим позициям.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку профиля для пустого или слишком длинного списка.
    pub fn tls_record_split_positions(
        id: StrategyId,
        positions: Vec<TlsSplitPosition>,
    ) -> Result<Self, ProfileError> {
        Ok(Self::new(
            id,
            StrategyProfile::TlsRecordSplit(TlsRecordSplitProfile::with_positions(positions)?),
        ))
    }

    /// Создаёт стратегию TCP split.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку профиля для нулевого или слишком большого смещения.
    pub fn tcp_split(id: StrategyId, split_at: usize) -> Result<Self, ProfileError> {
        Ok(Self::new(
            id,
            StrategyProfile::TcpSplit(TcpSplitProfile::new(split_at)?),
        ))
    }

    /// Создаёт стратегию fake TLS.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку профиля для нулевого или слишком большого TTL.
    pub fn fake_tls(
        id: StrategyId,
        sni: adpi_model::DomainName,
        ttl: u8,
    ) -> Result<Self, ProfileError> {
        Self::fake_tls_with_fooling(id, sni, ttl, 1, 0)
    }

    /// Создаёт стратегию fake TLS с повторами и сдвигом sequence.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку профиля для недопустимых TTL, повторов или сдвига.
    pub fn fake_tls_with_fooling(
        id: StrategyId,
        sni: adpi_model::DomainName,
        ttl: u8,
        repeats: u8,
        seq_offset: u32,
    ) -> Result<Self, ProfileError> {
        Self::fake_tls_full(id, sni, ttl, repeats, seq_offset, 0)
    }

    /// Создаёт стратегию fake TLS с повторами, сдвигом sequence и разделением.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку профиля для недопустимых параметров.
    pub fn fake_tls_full(
        id: StrategyId,
        sni: adpi_model::DomainName,
        ttl: u8,
        repeats: u8,
        seq_offset: u32,
        split_at: usize,
    ) -> Result<Self, ProfileError> {
        Ok(Self::new(
            id,
            StrategyProfile::FakeTls(FakeTlsProfile::with_split(
                sni, ttl, repeats, seq_offset, split_at,
            )?),
        ))
    }

    /// Создаёт стратегию fake TLS из полного набора параметров.
    ///
    /// # Errors
    ///
    /// Возвращает ошибку профиля для недопустимых TTL, повторов, сдвига,
    /// смещения разделения или ack_offset.
    pub fn fake_tls_with_options(
        id: StrategyId,
        options: FakeTlsOptions,
    ) -> Result<Self, ProfileError> {
        Ok(Self::new(
            id,
            StrategyProfile::FakeTls(FakeTlsProfile::with_options(options)?),
        ))
    }

    /// Применяет стратегию к разобранному пакету.
    ///
    /// Никогда не паникует и не возвращает пустой план: неподдерживаемый
    /// пакет или impostor-пакет дают Direct.
    #[must_use]
    pub fn apply(&self, packet: &PacketView<'_>) -> TransformPlan {
        self.apply_with_context(packet, ApplyContext::default())
    }

    /// Применяет стратегию к разобранному пакету с учётом контекста потока.
    ///
    /// Никогда не паникует и не возвращает пустой план: неподдерживаемый
    /// пакет или impostor-пакет дают Direct.
    #[must_use]
    pub fn apply_with_context(&self, packet: &PacketView<'_>, ctx: ApplyContext) -> TransformPlan {
        if packet.addr().impostor {
            return TransformPlan::direct_view(packet);
        }
        let plan = match &self.profile {
            StrategyProfile::Direct => direct::apply(packet),
            StrategyProfile::TlsRecordSplit(profile) => tls_record_split::apply(profile, packet),
            StrategyProfile::TcpSplit(profile) => tcp_split::apply(profile, packet),
            StrategyProfile::FakeTls(profile) => fake_tls::apply_with_context(profile, packet, ctx),
            StrategyProfile::Composite(profile) => {
                composite::apply_with_context(profile, packet, ctx)
            }
            StrategyProfile::HostFakeSplit(profile) => {
                hostfakesplit::apply_with_context(profile, packet, ctx)
            }
            StrategyProfile::IpFrag(profile) => profile.apply(packet),
            StrategyProfile::UdpLen(profile) => profile.apply(packet),
            StrategyProfile::SynData(profile) => profile.apply(packet),
        };
        match self.window_size {
            Some(window) => wssize::clamp_plan(plan, window),
            None => plan,
        }
    }

    /// Возвращает виды шагов профиля в порядке применения.
    ///
    /// Описание только для диагностики и evidence и не меняет IPC-контракт:
    /// композиция возвращает `["fake", "split"]`, `["fake"]` или
    /// `["split"]`; плоские профили — один элемент.
    #[must_use]
    pub fn chain(&self) -> Vec<&'static str> {
        match &self.profile {
            StrategyProfile::Direct => vec!["direct"],
            StrategyProfile::TlsRecordSplit(_) => vec!["split"],
            StrategyProfile::TcpSplit(_) => vec!["tcp_split"],
            StrategyProfile::FakeTls(_) => vec!["fake"],
            StrategyProfile::Composite(profile) => profile.chain(),
            StrategyProfile::HostFakeSplit(_) => vec!["hostfakesplit"],
            StrategyProfile::IpFrag(_) => vec!["ipfrag"],
            StrategyProfile::UdpLen(_) => vec!["udplen"],
            StrategyProfile::SynData(_) => vec!["syndata"],
        }
    }

    /// Разбирает байты и применяет стратегию.
    ///
    /// Ошибка разбора не создаёт drop: возвращается Direct-план с исходными
    /// байтами.
    #[must_use]
    pub fn apply_bytes(&self, bytes: &[u8], addr: &PacketAddr) -> TransformPlan {
        match PacketView::parse(bytes, addr) {
            Ok(packet) => self.apply(&packet),
            Err(_) => TransformPlan::direct(bytes, addr),
        }
    }
}
