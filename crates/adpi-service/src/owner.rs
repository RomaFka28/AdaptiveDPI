//! Разрешение SID владельца named pipe.
//!
//! Сервис не должен молча выводить имя канала из токена процесса: под
//! LocalSystem это даёт канал `AdaptiveDPI.S-1-5-18`, к которому обычный
//! пользователь не подключится. SID владельца задаётся явно (переменная
//! окружения или файл установщика), а токен процесса используется только как
//! fallback для интерактивного запуска.
//!
//! Любой сервисный аккаунт — LocalSystem, LocalService, NetworkService и
//! виртуальные `S-1-5-80-*` — отклоняется как настроенный owner.sid, даже
//! если он пришёл из `ADPI_OWNER_SID` или файла: такой SID не является
//! интерактивным пользователем, и канал всё равно был бы недоступен клиенту.
//! Групповые SID отклоняет `PipeAcl` независимо от источника.

use adpi_ipc::PipeAcl;

#[cfg(windows)]
use std::path::{Path, PathBuf};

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
    /// Сервисный аккаунт не может быть владельцем пользовательского канала.
    ServiceAccountNotAllowed(String),
    /// Файл owner.sid присутствует, но не прошёл проверку доверия.
    InstallerFile(String),
    /// SID процесса-владельца не удалось получить.
    Process(String),
}

impl std::fmt::Display for OwnerSidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("owner SID is not configured"),
            Self::Invalid(message) => write!(f, "owner SID is invalid: {message}"),
            Self::ServiceAccountNotAllowed(sid) => write!(
                f,
                "service account {sid} cannot own the user pipe; configure an interactive user SID in {OWNER_SID_ENV} or {OWNER_SID_FILE}"
            ),
            Self::InstallerFile(message) => {
                write!(f, "{OWNER_SID_FILE} cannot be trusted: {message}")
            }
            Self::Process(message) => write!(f, "process owner SID is unavailable: {message}"),
        }
    }
}

impl std::error::Error for OwnerSidError {}

/// Возвращает true для встроенных и виртуальных сервисных аккаунтов.
///
/// Встроенные аккаунты — S-1-5-18 (LocalSystem), S-1-5-19 (LocalService) и
/// S-1-5-20 (NetworkService); виртуальные аккаунты — вся ветка NT SERVICE
/// (S-1-5-80 с любыми subauthorities, например
/// NT SERVICE\TrustedInstaller). Сама authority S-1-5-80 без subauthorities
/// тоже не пользовательский аккаунт. Ни один из этих SID не является
/// интерактивным пользователем, поэтому они не могут быть настроенным
/// owner.sid. Соседние authority (S-1-5-8, S-1-5-81, S-1-5-800) не
/// затрагиваются: сравнение идёт по целым компонентам SID, а не по префиксу
/// строки.
#[must_use]
pub fn is_service_account(sid: &str) -> bool {
    let Some(canonical) = adpi_ipc::canonicalize_sid(sid) else {
        return false;
    };
    matches!(
        canonical.as_str(),
        SYSTEM_SID | LOCAL_SERVICE_SID | NETWORK_SERVICE_SID | "S-1-5-80"
    ) || canonical.starts_with("S-1-5-80-")
}

/// Разрешает SID владельца по приоритету: явный, файл, токен процесса.
///
/// Явный источник (env или файл) имеет приоритет над токеном процесса, но
/// сервисный аккаунт отклоняется при любом источнике: установщик обязан
/// записать SID интерактивного пользователя. Возвращается каноническая форма
/// SID, поэтому разные записи одного аккаунта дают одно имя канала.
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
    if is_service_account(candidate) {
        return Err(OwnerSidError::ServiceAccountNotAllowed(
            adpi_ipc::canonicalize_sid(candidate).unwrap_or_else(|| candidate.to_owned()),
        ));
    }
    let acl = PipeAcl::new(candidate).map_err(|error| OwnerSidError::Invalid(error.to_string()))?;
    Ok(acl.owner_sid().to_owned())
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

/// Возвращает путь установщика к owner.sid в каталоге ProgramData.
#[cfg(windows)]
#[must_use]
pub fn owner_sid_file(program_data: &Path) -> PathBuf {
    program_data.join("AdaptiveDPI").join(OWNER_SID_FILE)
}

/// Читает owner.sid с политикой доверия по умолчанию.
///
/// Отсутствие файла — это Ok(None) (fallback на токен процесса). Любая
/// другая ошибка, включая present-but-untrusted файл, возвращается как
/// ошибка: молчаливое понижение доверия запрещено.
///
/// # Errors
///
/// Файл существует, но не читается или не прошёл проверку владельца/ACL.
#[cfg(windows)]
pub fn configured_owner_sid(program_data: &Path) -> Result<Option<String>, OwnerSidError> {
    configured_owner_sid_with_policy(
        program_data,
        &adpi_win::owner_file::OwnerFilePolicy::default(),
    )
}

/// Как configured_owner_sid, но с явной политикой доверия.
///
/// Параметр существует для тестов: production всегда использует
/// OwnerFilePolicy::default (SYSTEM и Administrators).
///
/// # Errors
///
/// Файл существует, но не читается или не прошёл проверку владельца/ACL.
#[cfg(windows)]
pub fn configured_owner_sid_with_policy(
    program_data: &Path,
    policy: &adpi_win::owner_file::OwnerFilePolicy,
) -> Result<Option<String>, OwnerSidError> {
    let path = owner_sid_file(program_data);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(OwnerSidError::InstallerFile(format!(
            "cannot inspect {}: {error}",
            path.display()
        ))),
        Ok(_) => adpi_win::owner_file::read_owner_sid(&path, policy)
            .map(Some)
            .map_err(|error| OwnerSidError::InstallerFile(format!("{}: {error}", path.display()))),
    }
}

/// Разрешает owner SID из тех же источников, что и служба.
///
/// Приоритет: явное значение (OWNER_SID_ENV) -> доверенный
/// %ProgramData%\AdaptiveDPI\owner.sid -> SID текущего процесса.
/// Отсутствие каталога ProgramData означает отсутствие файла, а не ошибку.
///
/// # Errors
///
/// Ни один SID не задан, SID отклонён PipeAcl, или файл присутствует,
/// но не прошёл проверку доверия.
#[cfg(windows)]
pub fn resolve_owner_sid_sources(
    explicit: Option<&str>,
    program_data: Option<&Path>,
    process_sid: &str,
) -> Result<String, OwnerSidError> {
    resolve_owner_sid_sources_with_policy(
        explicit,
        program_data,
        process_sid,
        &adpi_win::owner_file::OwnerFilePolicy::default(),
    )
}

/// Как resolve_owner_sid_sources, но с явной политикой доверия к файлу.
///
/// Параметр существует для тестов; служба и CLI всегда используют
/// OwnerFilePolicy::default (SYSTEM и Administrators).
///
/// # Errors
///
/// Ни один SID не задан, SID отклонён PipeAcl, или файл присутствует,
/// но не прошёл проверку доверия.
#[cfg(windows)]
pub fn resolve_owner_sid_sources_with_policy(
    explicit: Option<&str>,
    program_data: Option<&Path>,
    process_sid: &str,
    policy: &adpi_win::owner_file::OwnerFilePolicy,
) -> Result<String, OwnerSidError> {
    let installer = match program_data {
        Some(root) => configured_owner_sid_with_policy(root, policy)?,
        None => None,
    };
    resolve_owner_sid(explicit, installer.as_deref(), process_sid)
}

/// Разрешает и проверяет owner SID для службы и CLI.
///
/// Дополнительно к resolve_owner_sid_sources SID проверяется через
/// Windows: владельцем канала может быть только пользовательский аккаунт,
/// а не группа и не неизвестный SID.
///
/// # Errors
///
/// Любая ошибка resolve_owner_sid_sources или SID не является
/// пользовательским аккаунтом.
#[cfg(windows)]
pub fn resolve_validated_owner_sid(
    explicit: Option<&str>,
    program_data: Option<&Path>,
    process_sid: &str,
) -> Result<String, OwnerSidError> {
    let sid = resolve_owner_sid_sources(explicit, program_data, process_sid)?;
    adpi_win::ipc_server::validate_owner_is_user_sid(&sid)
        .map_err(|error| OwnerSidError::Invalid(error.to_string()))?;
    Ok(sid)
}
