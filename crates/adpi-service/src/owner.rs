//! Разрешение SID владельца named pipe.
//!
//! Сервис не должен молча выводить имя канала из токена процесса: под
//! LocalSystem это даёт канал `AdaptiveDPI.S-1-5-18`, к которому обычный
//! пользователь не подключится. SID владельца задаётся явно (переменная
//! окружения или файл установщика), а токен процесса используется только как
//! fallback для интерактивного запуска.

use adpi_ipc::PipeAcl;

/// Переменная окружения с SID владельца.
pub const OWNER_SID_ENV: &str = "ADPI_OWNER_SID";
/// Имя файла с SID владельца в каталоге данных AdaptiveDPI.
pub const OWNER_SID_FILE: &str = "owner.sid";
/// Well-known SID LocalSystem.
pub const SYSTEM_SID: &str = "S-1-5-18";
/// Well-known SID LocalService.
pub const LOCAL_SERVICE_SID: &str = "S-1-5-19";
/// Well-known SID NetworkService.
pub const NETWORK_SERVICE_SID: &str = "S-1-5-20";

/// Ошибка разрешения SID владельца.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerSidError {
    /// Ни явный, ни fallback SID не задан.
    Empty,
    /// SID не прошёл `PipeAcl`.
    Invalid(String),
    /// Сервисный аккаунт нельзя использовать без явного SID пользователя.
    ServiceAccountRequiresExplicit(String),
}

impl std::fmt::Display for OwnerSidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("owner SID is not configured"),
            Self::Invalid(message) => write!(f, "owner SID is invalid: {message}"),
            Self::ServiceAccountRequiresExplicit(sid) => write!(
                f,
                "service account {sid} cannot own the user pipe; configure {OWNER_SID_ENV} or {OWNER_SID_FILE}"
            ),
        }
    }
}

impl std::error::Error for OwnerSidError {}

/// Возвращает true для встроенных сервисных аккаунтов.
#[must_use]
pub fn is_service_account(sid: &str) -> bool {
    matches!(sid, SYSTEM_SID | LOCAL_SERVICE_SID | NETWORK_SERVICE_SID)
}

/// Разрешает SID владельца по приоритету: явный, файл, токен процесса.
///
/// Явный источник (env или файл) имеет приоритет. Если SID взят из токена
/// процесса и это сервисный аккаунт, возвращается ошибка: установщик обязан
/// записать SID интерактивного пользователя.
pub fn resolve_owner_sid(
    explicit: Option<&str>,
    file: Option<&str>,
    process_sid: &str,
) -> Result<String, OwnerSidError> {
    let configured = non_empty(explicit).or_else(|| non_empty(file));
    let candidate = configured.unwrap_or(process_sid).trim();
    if candidate.is_empty() {
        return Err(OwnerSidError::Empty);
    }
    if configured.is_none() && is_service_account(candidate) {
        return Err(OwnerSidError::ServiceAccountRequiresExplicit(
            candidate.to_owned(),
        ));
    }
    PipeAcl::new(candidate).map_err(|error| OwnerSidError::Invalid(error.to_string()))?;
    Ok(candidate.to_owned())
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}
