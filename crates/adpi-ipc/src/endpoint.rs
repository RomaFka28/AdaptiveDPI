//! Единый источник имени локального named pipe.
//!
//! Сервис, installer contract и CLI adapter обязаны строить имя канала из
//! одного и того же `LocalEndpoint`, а не выводить его независимо из токена
//! процесса. Иначе служба под LocalSystem и клиент пользователя откроют разные
//! каналы.

use crate::proto::{AclError, PipeAcl};

/// Префикс локального named pipe AdaptiveDPI.
pub const PIPE_NAME_PREFIX: &str = r"\\.\pipe\AdaptiveDPI.";

/// Разрешённый локальный endpoint: SID владельца и полное имя канала.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalEndpoint {
    owner_sid: String,
    pipe_name: String,
}

impl LocalEndpoint {
    /// Создаёт endpoint для SID владельца.
    ///
    /// SID проверяется той же `PipeAcl` policy, что и DACL канала: широкие
    /// well-known SID отклоняются.
    pub fn new(owner_sid: impl Into<String>) -> Result<Self, AclError> {
        let acl = PipeAcl::new(owner_sid)?;
        let owner_sid = acl.owner_sid().to_owned();
        let pipe_name = format!("{PIPE_NAME_PREFIX}{owner_sid}");
        Ok(Self {
            owner_sid,
            pipe_name,
        })
    }

    /// Возвращает SID владельца.
    #[must_use]
    pub fn owner_sid(&self) -> &str {
        &self.owner_sid
    }

    /// Возвращает полное имя канала.
    #[must_use]
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// Возвращает ACL policy для этого endpoint.
    #[must_use]
    pub fn acl(&self) -> PipeAcl {
        PipeAcl::new(self.owner_sid.clone()).expect("endpoint owner SID is already validated")
    }
}

/// Возвращает каноническое имя канала для SID владельца.
pub fn pipe_name(owner_sid: &str) -> Result<String, AclError> {
    Ok(LocalEndpoint::new(owner_sid)?.pipe_name)
}
