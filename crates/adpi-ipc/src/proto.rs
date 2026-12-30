//! Локальный IPC-протокол AdaptiveDPI.
//!
//! Канал остаётся локальным named pipe; здесь только версионированный JSON,
//! корреляция request_id и pure ACL policy. Сетевых listener'ов нет.

use std::fmt;

use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Текущая версия протокола.
pub const PROTOCOL_VERSION: u16 = 2;
/// Максимальное число строк, которое может запросить log-tail.
pub const MAX_LOG_TAIL_LINES: u32 = 10_000;
/// Максимальное число строк на страницу selection-export.
pub const MAX_SELECTION_PAGE: u32 = 64;
/// Минимальный TTL тестового override в секундах.
pub const MIN_TEST_OVERRIDE_TTL_SECS: u64 = 1;
/// Максимальный TTL тестового override в секундах.
pub const MAX_TEST_OVERRIDE_TTL_SECS: u64 = 15;
/// Срок бездействия эксклюзивной сессии калибровки.
pub const CALIBRATION_SESSION_TTL_SECS: u64 = 120;

/// Default selection page size when the request omits it.
const fn default_selection_limit() -> u32 {
    MAX_SELECTION_PAGE
}
/// Well-known SID группы Administrators.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Команда раздела config.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigCommand {
    /// Проверить кандидата без активации.
    Validate,
    /// Применить проверенного кандидата из указанного каталога.
    Apply(String),
    /// Применить кандидат только при совпадении версии хранилища.
    ApplyChecked {
        /// Каталог исходных файлов.
        path: String,
        /// Ожидаемая сохранённая версия.
        expected_version: u64,
    },
    /// Применяет конфигурацию при действующей сессии калибровки.
    ApplyInCalibration {
        /// Каталог источника.
        path: String,
        /// Ожидаемая версия хранилища.
        expected_version: u64,
        /// Секрет сессии.
        session: String,
    },
    /// Проверить кандидат и показать последствия применения.
    Preview(String),
}

/// Команда раздела domains.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainCommand {
    /// Показать правила.
    List,
    /// Показать полное состояние выбора с трафиком постранично.
    ListSelection {
        /// Смещение первой строки.
        #[serde(default)]
        offset: u32,
        /// Число строк на страницу; по умолчанию максимальная страница.
        #[serde(default = "default_selection_limit")]
        limit: u32,
    },
    /// Добавить домен.
    Add(String),
    /// Удалить домен.
    Remove(String),
}

/// Команда локального CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    /// Статус сервиса.
    Status,
    /// Диагностика сервиса/драйвера/конфига/конфликтов.
    Doctor,
    /// Операция с конфигурацией.
    Config(ConfigCommand),
    /// Операция с правилами доменов.
    Domains(DomainCommand),
    /// Включить maintenance direct mode.
    Pause,
    /// Выключить maintenance direct mode.
    Resume,
    /// Включить или выключить автоматическую запись handshake-исходов.
    ///
    /// Это явный административный переключатель селектора; RuntimePolicy его
    /// не несёт, поэтому config apply не включает адаптацию молча.
    #[serde(rename = "auto-switch")]
    AutoSwitch {
        /// True включает автоматические смены стратегий.
        enabled: bool,
    },
    /// Проверить стратегию для домена.
    Probe(String),
    /// Последние строки локального лога.
    #[serde(rename = "log-tail")]
    LogTail {
        /// Максимальное число последних строк.
        lines: u32,
    },
    /// Временно переопределяет стратегию для одного домена (для калибровки).
    #[serde(rename = "set-test-override")]
    SetTestOverride {
        /// Домен, к которому применяется тестовая стратегия.
        domain: String,
        /// Идентификатор стратегии или `"direct"`.
        strategy: String,
        /// Время жизни override в секундах (`1..=15`).
        ttl_secs: u64,
    },
    /// Сбрасывает активный тестовый override.
    #[serde(rename = "clear-test-override")]
    ClearTestOverride,
    /// Устанавливает эксклюзивный override и возвращает секрет аренды.
    #[serde(rename = "set-leased-test-override")]
    SetLeasedTestOverride {
        /// Домен тестового override.
        domain: String,
        /// Стратегия или direct.
        strategy: String,
        /// Срок действия в секундах.
        ttl_secs: u64,
    },
    /// Освобождает override только при совпадении секрета аренды.
    #[serde(rename = "clear-leased-test-override")]
    ClearLeasedTestOverride {
        /// Секрет, полученный при установке override.
        lease: String,
    },
    /// Начинает эксклюзивную сессию калибровки.
    #[serde(rename = "begin-calibration")]
    BeginCalibration,
    /// Проверяет действующую сессию.
    #[serde(rename = "check-calibration")]
    CheckCalibration {
        /// Секрет сессии.
        session: String,
    },
    /// Завершает только указанную сессию.
    #[serde(rename = "end-calibration")]
    EndCalibration {
        /// Секрет сессии.
        session: String,
    },
    /// Устанавливает override в действующей сессии.
    #[serde(rename = "set-session-test-override")]
    SetSessionTestOverride {
        /// Секрет сессии.
        session: String,
        /// Домен.
        domain: String,
        /// Стратегия.
        strategy: String,
        /// Срок override.
        ttl_secs: u64,
    },
    /// Остановить сервис.
    Shutdown,
}

impl Command {
    /// Decodes one command and distinguishes an unknown name from an invalid
    /// shape, so the wire error code is the same on every transport.
    fn from_value(value: Value) -> Result<Self, ProtocolError> {
        match value {
            Value::String(name) => match name.as_str() {
                "status" => Ok(Self::Status),
                "doctor" => Ok(Self::Doctor),
                "pause" => Ok(Self::Pause),
                "resume" => Ok(Self::Resume),
                "clear-test-override" => Ok(Self::ClearTestOverride),
                "begin-calibration" => Ok(Self::BeginCalibration),
                "shutdown" => Ok(Self::Shutdown),
                _ => Err(ProtocolError::UnknownCommand),
            },
            Value::Object(mut fields) if fields.len() == 1 => {
                let (name, value) = fields.iter_mut().next().expect("one field");
                let name = name.clone();
                let value = value.clone();
                match name.as_str() {
                    "config" => ConfigCommand::deserialize(value)
                        .map(Self::Config)
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "domains" => DomainCommand::deserialize(value)
                        .map(Self::Domains)
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "probe" => String::deserialize(value)
                        .map(Self::Probe)
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "log-tail" => LogTailWire::deserialize(value)
                        .map(|wire| Self::LogTail { lines: wire.lines })
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "auto-switch" => AutoSwitchWire::deserialize(value)
                        .map(|wire| Self::AutoSwitch {
                            enabled: wire.enabled,
                        })
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "set-test-override" => SetTestOverrideWire::deserialize(value)
                        .map(|wire| Self::SetTestOverride {
                            domain: wire.domain,
                            strategy: wire.strategy,
                            ttl_secs: wire.ttl_secs,
                        })
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "set-leased-test-override" => SetTestOverrideWire::deserialize(value)
                        .map(|wire| Self::SetLeasedTestOverride {
                            domain: wire.domain,
                            strategy: wire.strategy,
                            ttl_secs: wire.ttl_secs,
                        })
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "clear-leased-test-override" => LeaseWire::deserialize(value)
                        .map(|wire| Self::ClearLeasedTestOverride { lease: wire.lease })
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "check-calibration" | "end-calibration" => SessionWire::deserialize(value)
                        .map(|wire| {
                            if name == "check-calibration" {
                                Self::CheckCalibration {
                                    session: wire.session,
                                }
                            } else {
                                Self::EndCalibration {
                                    session: wire.session,
                                }
                            }
                        })
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    "set-session-test-override" => SessionOverrideWire::deserialize(value)
                        .map(|wire| Self::SetSessionTestOverride {
                            session: wire.session,
                            domain: wire.domain,
                            strategy: wire.strategy,
                            ttl_secs: wire.ttl_secs,
                        })
                        .map_err(|error| ProtocolError::InvalidCommandShape(error.to_string())),
                    _ => Err(ProtocolError::UnknownCommand),
                }
            }
            _ => Err(ProtocolError::InvalidCommandShape(
                "invalid IPC command shape".to_owned(),
            )),
        }
    }
}

impl<'de> Deserialize<'de> for Command {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        Self::from_value(value).map_err(de::Error::custom)
    }
}

#[derive(Deserialize)]
struct LogTailWire {
    lines: u32,
}

#[derive(Deserialize)]
struct AutoSwitchWire {
    enabled: bool,
}

#[derive(Deserialize)]
struct SetTestOverrideWire {
    domain: String,
    strategy: String,
    ttl_secs: u64,
}

#[derive(Deserialize)]
struct LeaseWire {
    lease: String,
}

#[derive(Deserialize)]
struct SessionWire {
    session: String,
}

#[derive(Deserialize)]
struct SessionOverrideWire {
    session: String,
    domain: String,
    strategy: String,
    ttl_secs: u64,
}

fn is_valid_domain_name(input: &str) -> bool {
    let trimmed = input.strip_suffix('.').unwrap_or(input);
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// Запрос CLI к сервису.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RequestWire")]
pub struct Request {
    /// Версия протокола.
    pub version: u16,
    /// Идентификатор для корреляции ответа.
    pub request_id: u64,
    /// Команда.
    pub command: Command,
}

#[derive(Deserialize)]
struct RequestWire {
    version: Value,
    request_id: u64,
    command: Value,
}

impl TryFrom<RequestWire> for Request {
    type Error = ProtocolError;

    fn try_from(wire: RequestWire) -> Result<Self, Self::Error> {
        let version = wire
            .version
            .as_u64()
            .and_then(|value| u16::try_from(value).ok())
            .ok_or(ProtocolError::InvalidVersion)?;
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::VersionMismatch {
                expected: PROTOCOL_VERSION,
                actual: version,
            });
        }
        let command = Command::from_value(wire.command)?;
        if let Command::LogTail { lines } = command {
            if lines > MAX_LOG_TAIL_LINES {
                return Err(ProtocolError::LimitExceeded {
                    max: MAX_LOG_TAIL_LINES,
                    actual: lines,
                });
            }
        }
        if let Command::Domains(DomainCommand::ListSelection { limit, .. }) = command {
            if limit == 0 || limit > MAX_SELECTION_PAGE {
                return Err(ProtocolError::InvalidCommandShape(format!(
                    "selection limit must be 1..={MAX_SELECTION_PAGE}"
                )));
            }
        }
        if let Command::SetTestOverride {
            ref domain,
            ref strategy,
            ttl_secs,
        }
        | Command::SetLeasedTestOverride {
            ref domain,
            ref strategy,
            ttl_secs,
        }
        | Command::SetSessionTestOverride {
            ref domain,
            ref strategy,
            ttl_secs,
            ..
        } = command
        {
            if !(MIN_TEST_OVERRIDE_TTL_SECS..=MAX_TEST_OVERRIDE_TTL_SECS).contains(&ttl_secs) {
                return Err(ProtocolError::InvalidCommandShape(format!(
                    "test override ttl_secs must be {MIN_TEST_OVERRIDE_TTL_SECS}..={MAX_TEST_OVERRIDE_TTL_SECS}"
                )));
            }
            if !is_valid_domain_name(domain) {
                return Err(ProtocolError::InvalidCommandShape(
                    "test override domain must be a valid DNS host name".to_owned(),
                ));
            }
            if strategy.trim().is_empty() {
                return Err(ProtocolError::InvalidCommandShape(
                    "test override strategy must not be empty".to_owned(),
                ));
            }
        }
        Ok(Self {
            version,
            request_id: wire.request_id,
            command,
        })
    }
}

impl Request {
    /// Декодирует и проверяет запрос.
    pub fn from_json(json: &str) -> Result<Self, ProtocolError> {
        let wire: RequestWire = serde_json::from_str(json).map_err(ProtocolError::Json)?;
        Self::try_from(wire)
    }

    /// Кодирует запрос в JSON.
    pub fn to_json(&self) -> Result<String, ProtocolError> {
        serde_json::to_string(self).map_err(ProtocolError::Json)
    }
}

/// Структурированная ошибка IPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorPayload {
    /// Стабильный машинно-читаемый код.
    pub code: String,
    /// Сообщение без секретов и payload.
    pub message: String,
}

/// Ответ сервиса с тем же request_id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ResponseWire")]
pub struct Response {
    /// Версия протокола.
    pub version: u16,
    /// Идентификатор исходного запроса.
    pub request_id: u64,
    /// Результат команды.
    pub result: Result<Value, ErrorPayload>,
}

#[derive(Deserialize)]
struct ResponseWire {
    version: u16,
    request_id: u64,
    result: Result<Value, ErrorPayload>,
}

impl TryFrom<ResponseWire> for Response {
    type Error = ProtocolError;

    fn try_from(wire: ResponseWire) -> Result<Self, Self::Error> {
        if wire.version != PROTOCOL_VERSION {
            return Err(ProtocolError::VersionMismatch {
                expected: PROTOCOL_VERSION,
                actual: wire.version,
            });
        }
        Ok(Self {
            version: wire.version,
            request_id: wire.request_id,
            result: wire.result,
        })
    }
}

impl Response {
    /// Создаёт успешный ответ.
    #[must_use]
    pub fn success(request_id: u64, value: Value) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            result: Ok(value),
        }
    }

    /// Создаёт ошибочный ответ.
    #[must_use]
    pub fn error(request_id: u64, code: &str, message: &str) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id,
            result: Err(ErrorPayload {
                code: code.to_owned(),
                message: message.to_owned(),
            }),
        }
    }

    /// Декодирует ответ и проверяет версию.
    pub fn from_json(json: &str) -> Result<Self, ProtocolError> {
        let wire: ResponseWire = serde_json::from_str(json).map_err(ProtocolError::Json)?;
        Self::try_from(wire)
    }

    /// Кодирует ответ в JSON.
    pub fn to_json(&self) -> Result<String, ProtocolError> {
        serde_json::to_string(self).map_err(ProtocolError::Json)
    }

    /// Проверяет корреляцию с запросом.
    pub fn expect_for(self, request_id: u64) -> Result<Self, ProtocolError> {
        if self.request_id != request_id {
            return Err(ProtocolError::RequestIdMismatch {
                expected: request_id,
                actual: self.request_id,
            });
        }
        Ok(self)
    }
}

/// Pure ACL policy для named pipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeAcl {
    owner_sid: String,
}

impl PipeAcl {
    /// Создаёт политику для SID вызывающего пользователя и Administrators.
    ///
    /// Windows-слой обязан передать SID пользователя, а не SID процесса SYSTEM.
    /// Групповые и широкие well-known SID (Everyone, Authenticated Users,
    /// BUILTIN\\Users, BUILTIN\\Power Users, INTERACTIVE и т. п.) отклоняются:
    /// иначе канал открыт целой группе. SID канонизируется, поэтому разные
    /// текстовые формы одного SID сравниваются одинаково.
    pub fn new(owner_sid: impl Into<String>) -> Result<Self, AclError> {
        let owner_sid = owner_sid.into();
        if owner_sid.trim().is_empty() {
            return Err(AclError::EmptyOwner);
        }
        let owner_sid = canonicalize_sid(&owner_sid).ok_or(AclError::InvalidOwner)?;
        if !owner_sid.starts_with("S-1-") {
            return Err(AclError::InvalidOwner);
        }
        if !is_user_account_sid(&owner_sid) {
            return Err(AclError::BroadOwner);
        }
        Ok(Self { owner_sid })
    }

    /// Возвращает SID владельца.
    #[must_use]
    pub fn owner_sid(&self) -> &str {
        &self.owner_sid
    }

    /// Возвращает фиксированный SID Administrators.
    #[must_use]
    pub const fn administrators_sid(&self) -> &'static str {
        ADMINISTRATORS_SID
    }

    /// Возвращает SID для построения DACL.
    #[must_use]
    pub fn allowed_sids(&self) -> Vec<&str> {
        vec![self.owner_sid(), ADMINISTRATORS_SID]
    }

    /// Возвращает true только для точного владельца или Administrators.
    ///
    /// SID канонизируется перед сравнением, поэтому S-1-5-21-0001-... и
    /// S-1-5-21-1-... — один и тот же владелец.
    #[must_use]
    pub fn allows(&self, sid: &str) -> bool {
        let Some(candidate) = canonicalize_sid(sid) else {
            return false;
        };
        candidate == self.owner_sid || candidate == ADMINISTRATORS_SID
    }
}

/// Возвращает каноническую текстовую форму SID.
///
/// Канонизация убирает ведущие нули и нормализует префикс, чтобы один SID,
/// записанный разными строками, сравнивался одинаково. None означает
/// синтаксическую ошибку или переполнение компонента.
#[must_use]
pub fn canonicalize_sid(sid: &str) -> Option<String> {
    let mut parts = sid.trim().split('-');
    let prefix = parts.next()?;
    if !prefix.eq_ignore_ascii_case("S") {
        return None;
    }
    let revision = parse_sid_component(parts.next()?, u64::from(u8::MAX))?;
    let authority = parse_sid_component(parts.next()?, (1u64 << 48) - 1)?;
    let mut subauthorities = Vec::new();
    for part in parts {
        if subauthorities.len() == 15 {
            return None;
        }
        subauthorities.push(parse_sid_component(part, u64::from(u32::MAX))?);
    }
    if subauthorities.is_empty() {
        return None;
    }

    let mut canonical = format!("S-{revision}-{authority}");
    for subauthority in subauthorities {
        canonical.push('-');
        canonical.push_str(&subauthority.to_string());
    }
    Some(canonical)
}

fn parse_sid_component(value: &str, max: u64) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed: u64 = value.parse().ok()?;
    (parsed <= max).then_some(parsed)
}

/// Возвращает true только для SID пользовательского аккаунта.
///
/// Домен BUILTIN (S-1-5-32-*) содержит только группы, а одиночные
/// идентичности NT AUTHORITY вроде INTERACTIVE/AUTHENTICATED USERS — тоже
/// группы или logon-идентичности. Владельцем канала может быть только
/// локальный/доменный аккаунт (S-1-5-21-*), виртуальный сервисный аккаунт
/// (S-1-5-80-*), встроенный сервисный аккаунт (S-1-5-18..20) или
/// Azure AD аккаунт (S-1-12-*).
fn is_user_account_sid(canonical: &str) -> bool {
    let mut parts = canonical.split('-');
    let (Some(_), Some("1"), Some(authority)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let Ok(authority) = authority.parse::<u64>() else {
        return false;
    };
    let subauthorities: Vec<u64> = parts.filter_map(|part| part.parse().ok()).collect();
    match (authority, subauthorities.as_slice()) {
        (5, [first, ..]) if *first == 21 || *first == 80 => true,
        (5, [single]) if (18..=20).contains(single) => true,
        (12, _) => true,
        _ => false,
    }
}

/// Ошибка создания ACL policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclError {
    /// Пустой SID владельца.
    EmptyOwner,
    /// Некорректный формат SID.
    InvalidOwner,
    /// Широкий или групповой well-known SID запрещён.
    BroadOwner,
}

impl fmt::Display for AclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyOwner => f.write_str("owner SID is empty"),
            Self::InvalidOwner => f.write_str("owner SID has invalid format"),
            Self::BroadOwner => f.write_str("broad owner SID is not allowed"),
        }
    }
}

impl std::error::Error for AclError {}

/// Ошибка протокола/framing.
#[derive(Debug)]
pub enum ProtocolError {
    /// Версия запроса не поддерживается.
    VersionMismatch {
        /// Поддерживаемая версия.
        expected: u16,
        /// Версия из запроса.
        actual: u16,
    },
    /// Поле версии не является числом в диапазоне u16.
    InvalidVersion,
    /// Команда неизвестна.
    UnknownCommand,
    /// Форма команды не соответствует протоколу.
    InvalidCommandShape(String),
    /// Некорректный JSON.
    Json(serde_json::Error),
    /// Кадр превышает лимит.
    FrameTooLarge {
        /// Максимальный разрешённый размер.
        max: usize,
        /// Фактический размер.
        actual: usize,
    },
    /// Кадр оборван.
    Truncated,
    /// После payload есть лишние байты.
    TrailingBytes,
    /// request_id ответа не совпал с запросом.
    RequestIdMismatch {
        /// Ожидаемый идентификатор.
        expected: u64,
        /// Полученный идентификатор.
        actual: u64,
    },
    /// Значение превышает протокольный лимит.
    LimitExceeded {
        /// Максимальное значение.
        max: u32,
        /// Полученное значение.
        actual: u32,
    },
    /// Ошибка локального транспорта с устойчивым классом.
    ///
    /// Класс отделяет причину (ACL, DACL, владелец, занятое имя, отказ
    /// клиента, отмена, таймаут, Win32) от текста: вызывающий код может
    /// принять решение по классу, не разбирая сообщение, а исходный текст
    /// и код Win32 сохраняются без потерь.
    Transport {
        /// Устойчивый машинно-читаемый класс.
        class: &'static str,
        /// Исходный текст ошибки, включая код Win32, если он был.
        message: String,
    },
    /// Транспорт закрыт.
    Closed,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionMismatch { expected, actual } => {
                write!(
                    f,
                    "protocol version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidVersion => f.write_str("invalid protocol version"),
            Self::UnknownCommand => f.write_str("unknown IPC command"),
            Self::InvalidCommandShape(message) => write!(f, "invalid IPC command shape: {message}"),
            Self::Json(error) => write!(f, "invalid IPC JSON: {error}"),
            Self::FrameTooLarge { max, actual } => {
                write!(f, "IPC frame too large: {actual} bytes (max {max})")
            }
            Self::Truncated => f.write_str("truncated IPC frame"),
            Self::TrailingBytes => f.write_str("trailing bytes after IPC frame"),
            Self::RequestIdMismatch { expected, actual } => {
                write!(
                    f,
                    "IPC request id mismatch: expected {expected}, got {actual}"
                )
            }
            Self::LimitExceeded { max, actual } => {
                write!(f, "IPC value {actual} exceeds limit {max}")
            }
            Self::Transport { class, message } => {
                write!(f, "IPC transport error ({class}): {message}")
            }
            Self::Closed => f.write_str("IPC transport is closed"),
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(error) => Some(error),
            _ => None,
        }
    }
}

/// Статус opt-in автопаузы при активном стороннем full-tunnel VPN.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPauseStatus {
    /// Включена ли автопауза в `service.toml` (`[limits].vpn_auto_pause`).
    pub enabled: bool,
    /// Находится ли служба на паузе именно из-за обнаруженного full-tunnel VPN.
    pub auto_paused: bool,
    /// Обнаружен ли активный сторонний full-tunnel VPN.
    pub vpn_detected: bool,
    /// Обнаружен ли активный TUN-адаптер Clash Verge / Mihomo.
    pub clash_verge_detected: bool,
    /// Ограниченный список имён обнаруженных VPN-адаптеров.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_vpns: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn override_request(command_json: &str) -> Result<Request, ProtocolError> {
        let json =
            format!(r#"{{"version":{PROTOCOL_VERSION},"request_id":1,"command":{command_json}}}"#);
        Request::from_json(&json)
    }

    #[test]
    fn test_override_variants_reject_invalid_ttl_domain_and_strategy() {
        let cases = [
            ("set-test-override", ""),
            ("set-leased-test-override", ""),
            ("set-session-test-override", r#","session":"tok-1""#),
        ];
        for (cmd, extra) in cases {
            // Valid request passes.
            let ok = format!(
                r#"{{"{cmd}":{{"domain":"example.com","strategy":"split_1","ttl_secs":5{extra}}}}}"#
            );
            assert!(override_request(&ok).is_ok(), "{cmd} valid should pass");

            // Invalid ttl_secs (0 and > MAX).
            for ttl in [0, MAX_TEST_OVERRIDE_TTL_SECS + 1] {
                let bad_ttl = format!(
                    r#"{{"{cmd}":{{"domain":"example.com","strategy":"split_1","ttl_secs":{ttl}{extra}}}}}"#
                );
                assert!(
                    matches!(
                        override_request(&bad_ttl),
                        Err(ProtocolError::InvalidCommandShape(_))
                    ),
                    "{cmd} ttl={ttl} must fail"
                );
            }

            // Invalid domain.
            for domain in ["", "-bad.example", "not a domain", "exa_mple.com"] {
                let bad_domain = format!(
                    r#"{{"{cmd}":{{"domain":"{domain}","strategy":"split_1","ttl_secs":5{extra}}}}}"#
                );
                assert!(
                    matches!(
                        override_request(&bad_domain),
                        Err(ProtocolError::InvalidCommandShape(_))
                    ),
                    "{cmd} domain={domain:?} must fail"
                );
            }

            // Empty / whitespace strategy.
            for strategy in ["", "   "] {
                let bad_strategy = format!(
                    r#"{{"{cmd}":{{"domain":"example.com","strategy":"{strategy}","ttl_secs":5{extra}}}}}"#
                );
                assert!(
                    matches!(
                        override_request(&bad_strategy),
                        Err(ProtocolError::InvalidCommandShape(_))
                    ),
                    "{cmd} strategy={strategy:?} must fail"
                );
            }
        }
    }
}
