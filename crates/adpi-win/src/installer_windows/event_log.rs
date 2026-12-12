//! Event Log source registration: ownership checks, creation and removal.

use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCreateKeyExW, RegDeleteKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
    KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_CREATED_NEW_KEY, REG_OPENED_EXISTING_KEY,
    REG_OPTION_NON_VOLATILE,
};

use super::{
    io_error, registry_error, registry_string, set_registry_dword, set_registry_string, wide_str,
    KeyGuard,
};
use crate::installer::{valid_install_id, SERVICE_BINARY_FILE};
use crate::service_manager::ServiceControlError;

/// Full Event Log source key.
pub const EVENT_LOG_SOURCE_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI";

/// Event Log source key relative to HKLM.
pub const EVENT_LOG_SOURCE_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\EventLog\Application\AdaptiveDPI";

/// Value name that carries the per-install Event Log ownership marker.
pub const EVENT_LOG_MARKER_VALUE: &str = "AdpiInstallId";

const EVENT_MESSAGE_FILE_VALUE: &str = "EventMessageFile";
const TYPES_SUPPORTED_VALUE: &str = "TypesSupported";
const EVENT_LOG_TYPES: u32 = 7; // error | warning | information

/// Accepts a new source or an existing source that already is this install.
///
/// `RegCreateKeyExW` reports either a newly created key or an existing one.
/// A leftover key from a previous install of the same root is adopted: its
/// `EventMessageFile` still names this install's service binary, and refusing
/// it would make a reinstall impossible after an interrupted uninstall. Any
/// other existing source is foreign and is never modified.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for an existing foreign source, a missing
/// message file on an existing key, or an unexpected disposition.
pub fn require_usable_event_log_key(
    disposition: u32,
    registered_message_file: Option<&str>,
    expected_binary: &Path,
) -> Result<(), ServiceControlError> {
    if disposition == REG_CREATED_NEW_KEY {
        return Ok(());
    }
    if disposition == REG_OPENED_EXISTING_KEY {
        let ours = registered_message_file.is_some_and(|registered| {
            registered.eq_ignore_ascii_case(&expected_binary.to_string_lossy())
        });
        if ours {
            return Ok(());
        }
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} already exists; refusing to modify an existing Event Log source"
        )));
    }
    Err(io_error(format!(
        "RegCreateKeyExW returned unexpected disposition {disposition}"
    )))
}

/// Returns Ok only when a registered Event Log source belongs to this install.
///
/// The message file is the ownership proof: it must be `install_root` joined
/// with the service binary name. The marker must be present, but a stale
/// marker from an earlier install of the same root is still ours — refusing it
/// would leave a source behind that blocks every later install. A different
/// message file is a foreign source and is never deleted.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when the source has no marker, the
/// expected id is empty, or the message file belongs to another install.
pub fn event_log_source_matches(
    registered_message_file: &str,
    registered_marker: &str,
    install_root: &Path,
    install_id: &str,
) -> Result<(), ServiceControlError> {
    if install_id.is_empty() || registered_marker.is_empty() {
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} carries no install marker; refusing to delete it"
        )));
    }
    let expected = install_root.join(SERVICE_BINARY_FILE);
    if !registered_message_file.eq_ignore_ascii_case(&expected.to_string_lossy()) {
        return Err(io_error(format!(
            "{EVENT_LOG_SOURCE_KEY} points at {registered_message_file:?}, not this install's service binary; refusing to delete it"
        )));
    }
    Ok(())
}

pub(super) fn register_event_log_source(
    install_root: &Path,
    install_id: &str,
) -> Result<(), ServiceControlError> {
    if !valid_install_id(install_id) {
        return Err(io_error(format!(
            "install id {install_id:?} is not a valid Event Log marker"
        )));
    }
    let binary = install_root.join(SERVICE_BINARY_FILE);
    let subkey = wide_str(EVENT_LOG_SOURCE_SUBKEY);
    let mut key: HKEY = null_mut();
    let mut disposition = 0u32;
    // SAFETY: the subkey is NUL-terminated, no class and no security
    // attributes are needed for a fixed machine key, and the handle is closed
    // by the guard below.
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            // Adopting a leftover source needs to read its message file, so
            // the create handle must carry KEY_QUERY_VALUE as well.
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            null(),
            &mut key,
            &mut disposition,
        )
    };
    if created != ERROR_SUCCESS {
        return Err(registry_error("RegCreateKeyExW", created));
    }
    let guard = KeyGuard(key);
    // An existing key is adopted only when it already points at this
    // install's binary; a foreign source is refused before any write.
    let existing_message = if disposition == REG_OPENED_EXISTING_KEY {
        Some(registry_string(key, EVENT_MESSAGE_FILE_VALUE)?)
    } else {
        None
    };
    require_usable_event_log_key(disposition, existing_message.as_deref(), &binary)?;
    let created_new = disposition == REG_CREATED_NEW_KEY;

    // The marker goes first: a partial registration is then still provably
    // owned by this install and rollback can delete it.
    let result = set_registry_string(key, EVENT_LOG_MARKER_VALUE, install_id)
        .and_then(|()| {
            set_registry_string(key, EVENT_MESSAGE_FILE_VALUE, &binary.to_string_lossy())
        })
        .and_then(|()| set_registry_dword(key, TYPES_SUPPORTED_VALUE, EVENT_LOG_TYPES));
    if let Err(error) = result {
        drop(guard);
        // Only a key this call created may be rolled back; an adopted source
        // stays, and the next uninstall still recognises it by its message
        // file.
        if created_new {
            let _ = delete_event_log_key();
        }
        return Err(error);
    }
    Ok(())
}

pub(super) fn unregister_event_log_source(
    install_root: &Path,
    install_id: &str,
) -> Result<(), ServiceControlError> {
    let subkey = wide_str(EVENT_LOG_SOURCE_SUBKEY);
    let mut key: HKEY = null_mut();
    // SAFETY: the subkey is NUL-terminated and the key handle is closed below.
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if opened == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if opened != ERROR_SUCCESS {
        return Err(registry_error("RegOpenKeyExW", opened));
    }
    let guard = KeyGuard(key);
    let registered_message_file = registry_string(key, EVENT_MESSAGE_FILE_VALUE);
    let registered_marker = registry_string(key, EVENT_LOG_MARKER_VALUE);
    drop(guard);

    event_log_source_matches(
        &registered_message_file?,
        &registered_marker?,
        install_root,
        install_id,
    )?;
    delete_event_log_key()
}

fn delete_event_log_key() -> Result<(), ServiceControlError> {
    let subkey = wide_str(EVENT_LOG_SOURCE_SUBKEY);
    // SAFETY: the subkey is NUL-terminated; the key is deleted from HKLM.
    let deleted =
        unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), KEY_WOW64_64KEY, 0) };
    match deleted {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        other => Err(registry_error("RegDeleteKeyExW", other)),
    }
}
