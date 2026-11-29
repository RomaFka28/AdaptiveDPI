//! Локальный IPC-протокол AdaptiveDPI.
//!
//! Канал остаётся локальным named pipe; здесь только версионированный JSON,
//! корреляция request_id и pure ACL policy. Сетевых listener'ов нет.

use std::fmt;

use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Текущая версия протокола.
pub const PROTOCOL_VERSION: u16 = 1;
/// Максимальное число строк, которое может запросить log-tail.
pub const MAX_LOG_TAIL_LINES: u32 = 10_000;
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
}

/// Команда раздела domains.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainCommand {
    /// Показать правила.
    List,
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
    /// Проверить стратегию для домена.
    Probe(String),
    /// Последние строки локального лога.
    #[serde(rename = "log-tail")]
    LogTail {
        /// Максимальное число последних строк.
        lines: u32,
    },
    /// Остановить сервис.
    Shutdown,
}

impl<'de> Deserialize<'de> for Command {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        match value {
            Value::String(name) => match name.as_str() {
                "status" => Ok(Self::Status),
                "doctor" => Ok(Self::Doctor),
                "pause" => Ok(Self::Pause),
                "resume" => Ok(Self::Resume),
                "shutdown" => Ok(Self::Shutdown),
                _ => Err(de::Error::custom(format!("unknown IPC command: {name}"))),
            },
            Value::Object(mut fields) if fields.len() == 1 => {
                let (name, value) = fields.iter_mut().next().expect("one field");
                let name = name.clone();
                let value = value.clone();
                match name.as_str() {
                    "config" => ConfigCommand::deserialize(value)
                        .map(Self::Config)
                        .map_err(de::Error::custom),
                    "domains" => DomainCommand::deserialize(value)
                        .map(Self::Domains)
                        .map_err(de::Error::custom),
                    "probe" => String::deserialize(value)
                        .map(Self::Probe)
                        .map_err(de::Error::custom),
                    "log-tail" => LogTailWire::deserialize(value)
                        .map(|wire| Self::LogTail { lines: wire.lines })
                        .map_err(de::Error::custom),
                    _ => Err(de::Error::custom(format!("unknown IPC command: {name}"))),
                }
            }
            _ => Err(de::Error::custom("invalid IPC command shape")),
        }
    }
}

#[derive(Deserialize)]
struct LogTailWire {
    lines: u32,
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
        let command = serde_json::from_value(wire.command).map_err(ProtocolError::Json)?;
        if let Command::LogTail { lines } = command {
            if lines > MAX_LOG_TAIL_LINES {
                return Err(ProtocolError::LimitExceeded {
                    max: MAX_LOG_TAIL_LINES,
                    actual: lines,
                });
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
    pub fn new(owner_sid: impl Into<String>) -> Result<Self, AclError> {
        let owner_sid = owner_sid.into();
        if owner_sid.is_empty() {
            return Err(AclError::EmptyOwner);
        }
        if !valid_sid(&owner_sid) {
            return Err(AclError::InvalidOwner);
        }
        if matches!(owner_sid.as_str(), "S-1-1-0" | "S-1-5-11" | "S-1-5-7") {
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
    #[must_use]
    pub fn allows(&self, sid: &str) -> bool {
        sid == self.owner_sid || sid == ADMINISTRATORS_SID
    }
}

fn valid_sid(sid: &str) -> bool {
    let mut parts = sid.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return false;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 3
}

/// Ошибка создания ACL policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclError {
    /// Пустой SID владельца.
    EmptyOwner,
    /// Некорректный формат SID.
    InvalidOwner,
    /// Широкий well-known SID запрещён.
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
