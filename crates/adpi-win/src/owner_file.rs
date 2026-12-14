//! Безопасное чтение installer-файла `owner.sid`.
//!
//! Файл задаёт SID пользователя, которому принадлежит named pipe. Если
//! доверять произвольному файлу, непривилегированный процесс мог бы подменить
//! владельца канала. Поэтому файл открывается по handle, и до чтения
//! проверяются его тип, размер, owner и DACL:
//!
//! - owner обязан быть SYSTEM или Administrators;
//! - DACL может содержать только plain `ACCESS_ALLOWED_ACE`; deny, audit и
//!   object ACE отклоняются, потому что их права не проверяются;
//! - каждая allow-ACE, маска которой пересекается с write-правами, должна
//!   указывать на доверенный SID (по умолчанию SYSTEM и Administrators);
//!   read-only ACE разрешены любому principal.
//!
//! Маски доступа не сравниваются побайтно — проверяется только пересечение с
//! write-правами. Установщик обязан задать protected DACL: унаследованные
//! write-ACE от CREATOR OWNER или BUILTIN\\Users попадают в проверку и
//! отклоняются.
//!
//! Production установщик реализует создание owner.sid с этими атрибутами;
//! реальная admin-установка на этой машине не выполнялась и остаётся за
//! runtime gate.

use std::ffi::OsStr;
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use adpi_ipc::{canonicalize_sid, ADMINISTRATORS_SID};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, ReadFile, BY_HANDLE_FILE_INFORMATION, DELETE,
    FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, OPEN_EXISTING, WRITE_DAC, WRITE_OWNER,
};

/// Well-known SID LocalSystem.
pub const SYSTEM_SID: &str = "S-1-5-18";

/// Максимальный размер файла: SID заметно короче.
pub const MAX_OWNER_SID_BYTES: u64 = 256;

const WRITE_ACCESS_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | WRITE_DAC
    | WRITE_OWNER
    | DELETE
    | GENERIC_WRITE
    | GENERIC_ALL;

/// Политика доверия к владельцу и write-ACE файла.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerFilePolicy {
    trusted_owners: Vec<String>,
}

impl Default for OwnerFilePolicy {
    fn default() -> Self {
        Self::new([SYSTEM_SID, ADMINISTRATORS_SID])
    }
}

impl OwnerFilePolicy {
    /// Создаёт политику из доверенных SID (канонизируются).
    #[must_use]
    pub fn new<I, S>(owners: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut trusted_owners: Vec<String> = owners
            .into_iter()
            .filter_map(|owner| canonicalize_sid(owner.as_ref()))
            .collect();
        trusted_owners.sort_unstable();
        trusted_owners.dedup();
        Self { trusted_owners }
    }

    /// Возвращает канонические доверенные SID.
    #[must_use]
    pub fn trusted_owners(&self) -> &[String] {
        &self.trusted_owners
    }

    fn trusts(&self, sid: &str) -> bool {
        canonicalize_sid(sid)
            .is_some_and(|canonical| self.trusted_owners.binary_search(&canonical).is_ok())
    }
}

/// ACE файла в упрощённом виде.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileAce {
    /// SID trustee.
    pub sid: String,
    /// Маска доступа ACE.
    pub mask: u32,
}

/// Ошибка чтения owner.sid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerFileError {
    /// Файл не читается или не является UTF-8.
    Io(String),
    /// Файл больше допустимого.
    TooLarge(u64),
    /// Путь не является обычным файлом (каталог, reparse point).
    NotRegularFile,
    /// Владелец файла не входит в политику доверия.
    UntrustedOwner(String),
    /// В DACL есть ACE типа, который проверка не интерпретирует.
    UnexpectedAceType(u8),
    /// Write-ACE выдан недоверенному principal.
    UntrustedAcl {
        /// SID из ACE.
        sid: String,
        /// Маска доступа ACE.
        mask: u32,
    },
}

impl fmt::Display for OwnerFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(f, "owner.sid cannot be read: {message}"),
            Self::TooLarge(size) => write!(f, "owner.sid is too large: {size} bytes"),
            Self::NotRegularFile => {
                f.write_str("owner.sid must be a regular file, not a directory or reparse point")
            }
            Self::UntrustedOwner(sid) => write!(
                f,
                "owner.sid is owned by {sid}; the installer must create it as SYSTEM or Administrators"
            ),
            Self::UnexpectedAceType(ace_type) => write!(
                f,
                "owner.sid DACL contains ACE type {ace_type}; only plain ACCESS_ALLOWED_ACE entries are inspected"
            ),
            Self::UntrustedAcl { sid, mask } => write!(
                f,
                "owner.sid write ACE for {sid} (mask {mask:#x}) is not installer-owned"
            ),
        }
    }
}

impl std::error::Error for OwnerFileError {}

/// Проверяет owner и ACE по уже прочитанному security descriptor.
///
/// Read-only ACE для BUILTIN\\Users допустимы; запись разрешена только
/// доверенным SID (по умолчанию SYSTEM и Administrators). Функция получает
/// только plain allow-ACE: записи других типов отсекает чтение security
/// descriptor, а маски сравниваются по пересечению с write-правами, не
/// побайтно.
pub fn owner_file_acl_is_trusted(
    owner_sid: &str,
    aces: &[FileAce],
    policy: &OwnerFilePolicy,
) -> Result<(), OwnerFileError> {
    let owner = canonicalize_sid(owner_sid)
        .ok_or_else(|| OwnerFileError::UntrustedOwner(owner_sid.to_owned()))?;
    if !policy.trusts(&owner) {
        return Err(OwnerFileError::UntrustedOwner(owner));
    }
    for ace in aces {
        if ace.mask & WRITE_ACCESS_MASK == 0 {
            continue;
        }
        if !policy.trusts(&ace.sid) {
            return Err(OwnerFileError::UntrustedAcl {
                sid: ace.sid.clone(),
                mask: ace.mask,
            });
        }
    }
    Ok(())
}

/// Проверяет, что ни сам `path`, ни один из его существующих предков не
/// являются reparse point / symlink.
fn reject_reparse_ancestors(path: &Path) -> Result<(), OwnerFileError> {
    use std::os::windows::fs::MetadataExt;
    let mut acc = std::path::PathBuf::new();
    for component in path.components() {
        acc.push(component);
        if matches!(
            component,
            std::path::Component::Prefix(_) | std::path::Component::RootDir
        ) {
            continue;
        }
        match std::fs::symlink_metadata(&acc) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(OwnerFileError::NotRegularFile);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => return Err(OwnerFileError::Io(source.to_string())),
        }
    }
    Ok(())
}

/// Читает owner.sid через handle после проверки owner/ACL.
///
/// Проверка и чтение выполняются на одном handle, поэтому подмена файла между
/// ними невозможна; путь с reparse point (включая предков) отклоняется.
pub fn read_owner_sid(path: &Path, policy: &OwnerFilePolicy) -> Result<String, OwnerFileError> {
    reject_reparse_ancestors(path)?;
    let wide_path: Vec<u16> = OsStr::new(path.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: путь NUL-terminated; handle закрывается guard-ом.
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io_error("CreateFileW"));
    }
    let _handle = HandleGuard(handle);

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle открыт на чтение, структура принадлежит этому вызову.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io_error("GetFileInformationByHandle"));
    }
    if info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(OwnerFileError::NotRegularFile);
    }
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size > MAX_OWNER_SID_BYTES {
        return Err(OwnerFileError::TooLarge(size));
    }

    let (owner_sid, aces) = read_security(handle)?;
    owner_file_acl_is_trusted(&owner_sid, &aces, policy)?;
    read_text(handle)
}

fn read_security(handle: HANDLE) -> Result<(String, Vec<FileAce>), OwnerFileError> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();

    // SAFETY: descriptor выделяется GetSecurityInfo и освобождается guard-ом.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(OwnerFileError::Io(format!(
            "GetSecurityInfo failed with Win32 error {status}"
        )));
    }
    let _descriptor = OwnedDescriptor(descriptor);
    if owner.is_null() {
        return Err(OwnerFileError::Io("owner.sid has no owner".to_owned()));
    }
    if dacl.is_null() {
        return Err(OwnerFileError::Io("owner.sid has no DACL".to_owned()));
    }

    let owner_sid = sid_to_string(owner)?;
    // SAFETY: `dacl` проверен на non-null и живёт до освобождения `_descriptor`.
    let parsed = unsafe { crate::acl::read_win32_acl(dacl) }
        .map_err(|error| OwnerFileError::Io(error.to_string()))?;

    let mut aces = Vec::with_capacity(parsed.aces.len());
    for ace in parsed.aces {
        match ace {
            crate::acl::ParsedAce::Allow { sid, mask, .. } => {
                aces.push(FileAce { sid, mask });
            }
            crate::acl::ParsedAce::Other { ace_type, .. } => {
                return Err(OwnerFileError::UnexpectedAceType(ace_type));
            }
        }
    }
    Ok((owner_sid, aces))
}

fn read_text(handle: HANDLE) -> Result<String, OwnerFileError> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; MAX_OWNER_SID_BYTES as usize + 1];
    loop {
        let mut read = 0u32;
        // SAFETY: буфер принадлежит этому вызову и достаточен для запроса.
        let ok = unsafe {
            ReadFile(
                handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io_error("ReadFile"));
        }
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..read as usize]);
        if bytes.len() as u64 > MAX_OWNER_SID_BYTES {
            return Err(OwnerFileError::TooLarge(bytes.len() as u64));
        }
    }

    let text = String::from_utf8(bytes)
        .map_err(|_| OwnerFileError::Io("owner.sid is not valid UTF-8".to_owned()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(OwnerFileError::Io("owner.sid is empty".to_owned()));
    }
    Ok(trimmed.to_owned())
}

fn io_error(operation: &str) -> OwnerFileError {
    // SAFETY: GetLastError не принимает аргументов.
    let code = unsafe { GetLastError() };
    OwnerFileError::Io(format!("{operation} failed with Win32 error {code}"))
}

fn sid_to_string(sid: PSID) -> Result<String, OwnerFileError> {
    // SAFETY: SID валиден на время вызова.
    unsafe { crate::acl::sid_to_string(sid) }.map_err(|code| {
        OwnerFileError::Io(format!(
            "ConvertSidToStringSidW failed with Win32 error {code}"
        ))
    })
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: guard владеет handle и закрывает его один раз.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct OwnedDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: descriptor выделен GetSecurityInfo и ещё не освобождён.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_WRITE};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn unique_temp_file(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "adpi-owner-unit-{}-{}-{tag}.sid",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Applies a protected DACL from SDDL so the test exercises the same
    /// descriptor shape the installer must produce.
    fn apply_dacl_sddl(path: &Path, sddl: &str) {
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: SDDL is NUL-terminated, the descriptor is released below.
        let converted = unsafe {
            windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl).as_ptr(),
                windows_sys::Win32::Security::Authorization::SDDL_REVISION,
                &mut descriptor,
                null_mut(),
            )
        };
        assert_ne!(converted, 0, "test SDDL is valid: {sddl}");

        let mut dacl_present = 0i32;
        let mut dacl: *mut ACL = null_mut();
        let mut dacl_defaulted = 0i32;
        // SAFETY: descriptor was allocated by the conversion above.
        let got_dacl = unsafe {
            GetSecurityDescriptorDacl(
                descriptor,
                &mut dacl_present,
                &mut dacl,
                &mut dacl_defaulted,
            )
        };
        assert_ne!(got_dacl, 0);

        let path_wide = wide(path.to_string_lossy().as_ref());
        // SAFETY: path_wide is NUL-terminated; handle is closed by HandleGuard.
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                WRITE_DAC | windows_sys::Win32::Storage::FileSystem::READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        assert_ne!(
            handle,
            INVALID_HANDLE_VALUE,
            "open {} for WRITE_DAC",
            path.display()
        );
        let _guard = HandleGuard(handle);
        // SAFETY: handle is open with WRITE_DAC and dacl stays valid until LocalFree.
        let status = unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        // SAFETY: descriptor was allocated by the conversion above.
        unsafe {
            LocalFree(descriptor as HLOCAL);
        }
        assert_eq!(status, 0, "test DACL is applied to {}", path.display());
    }

    fn open_for_read(path: &Path) -> HANDLE {
        // SAFETY: the path is NUL-terminated; the handle is closed by the test.
        let handle = unsafe {
            CreateFileW(
                wide(path.to_string_lossy().as_ref()).as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE, "test file opens");
        handle
    }

    #[test]
    fn a_dacl_with_an_extra_deny_ace_is_rejected() {
        let path = unique_temp_file("deny-ace");
        std::fs::write(&path, "S-1-5-21-1111-2222-3333-1001").expect("fixture is written");
        // Everyone gets full control; the deny entry grants nothing and must
        // still be visible as an ACE the write-ACE validation did not inspect.
        apply_dacl_sddl(&path, "D:P(A;;FA;;;WD)(D;;WD;;;WD)");

        let handle = open_for_read(&path);
        let result = read_security(handle);
        // SAFETY: the handle is owned by this test.
        unsafe {
            CloseHandle(handle);
        }

        let error = result.expect_err("an uninspected deny ACE must not be skipped");
        assert!(
            matches!(error, OwnerFileError::UnexpectedAceType(_)),
            "expected UnexpectedAceType, got {error:?}"
        );

        let _ = std::fs::remove_file(&path);
    }
}
