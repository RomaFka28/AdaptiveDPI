//! Локальный IPC-протокол AdaptiveDPI.
//!
//! Канал остаётся локальным named pipe; здесь только версионированный JSON,
//! корреляция request_id и pure ACL policy. Сетевых listener'ов нет.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Текущая версия протокола.
pub const PROTOCOL_VERSION: u16 = 1;

/// Команда раздела config.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigCommand {
    /// Проверить кандидата без активации.
    Validate,
    /// Применить проверенного кандидата.
    Apply,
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Неизвестная команда из более новой версии.
    #[serde(other)]
    Unknown,
}

/// Запрос CLI к сервису.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Версия протокола.
    pub version: u16,
    /// Идентификатор для корреляции ответа.
    pub request_id: u64,
    /// Команда.
    pub command: Command,
}

impl Request {
    /// Декодирует и проверяет запрос.
    pub fn from_json(json: &str) -> Result<Self, ProtocolError> {
        let request: Self = serde_json::from_str(json).map_err(ProtocolError::Json)?;
        if request.version != PROTOCOL_VERSION {
            return Err(ProtocolError::VersionMismatch {
                expected: PROTOCOL_VERSION,
                actual: request.version,
            });
        }
        if request.command == Command::Unknown {
            return Err(ProtocolError::UnknownCommand);
        }
        Ok(request)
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
pub struct Response {
    /// Версия протокола.
    pub version: u16,
    /// Идентификатор исходного запроса.
    pub request_id: u64,
    /// Результат команды.
    pub result: Result<serde_json::Value, ErrorPayload>,
}

impl Response {
    /// Создаёт успешный ответ.
    #[must_use]
    pub fn success(request_id: u64, value: serde_json::Value) -> Self {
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

    /// Декодирует ответ.
    pub fn from_json(json: &str) -> Result<Self, ProtocolError> {
        serde_json::from_str(json).map_err(ProtocolError::Json)
    }

    /// Кодирует ответ в JSON.
    pub fn to_json(&self) -> Result<String, ProtocolError> {
        serde_json::to_string(self).map_err(ProtocolError::Json)
    }
}

/// Pure ACL policy для named pipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeAcl {
    owner_sid: String,
    administrators_sid: String,
}

impl PipeAcl {
    /// Создаёт политику владельца и Administrators.
    #[must_use]
    pub fn new(owner_sid: impl Into<String>, administrators_sid: impl Into<String>) -> Self {
        Self {
            owner_sid: owner_sid.into(),
            administrators_sid: administrators_sid.into(),
        }
    }

    /// Возвращает true только для точного владельца или группы Administrators.
    #[must_use]
    pub fn allows(&self, sid: &str) -> bool {
        !sid.is_empty()
            && !self.owner_sid.is_empty()
            && !self.administrators_sid.is_empty()
            && (sid == self.owner_sid || sid == self.administrators_sid)
    }
}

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
            Self::UnknownCommand => f.write_str("unknown IPC command"),
            Self::Json(error) => write!(f, "invalid IPC JSON: {error}"),
            Self::FrameTooLarge { max, actual } => {
                write!(f, "IPC frame too large: {actual} bytes (max {max})")
            }
            Self::Truncated => f.write_str("truncated IPC frame"),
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
