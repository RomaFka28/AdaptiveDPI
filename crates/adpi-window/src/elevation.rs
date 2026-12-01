//! Token elevation check.
//!
//! Elevation is enforced only by `--mode live`, which refuses a non-elevated
//! token before any side effect. Preflight reports the read-only probe result
//! in its document without requiring it, so readiness can be checked from a
//! non-elevated shell. The check is read-only and uses the effective process
//! token.

use std::ptr::null_mut;

use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid, SECURITY_MAX_SID_SIZE,
};

use crate::orchestrator::ElevationCheck;

/// Production check backed by `CheckTokenMembership`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokenElevation;

impl ElevationCheck for TokenElevation {
    fn is_elevated(&self) -> Result<bool, String> {
        // SID storage is 68 bytes and aligned for the raw SID writes.
        let mut administrators = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: the buffer is exactly SECURITY_MAX_SID_SIZE bytes and size
        // reports its length; no domain SID is needed for the builtin alias.
        let created = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                null_mut(),
                administrators.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if created == 0 {
            return Err(format!(
                "CreateWellKnownSid failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut member = 0;
        // SAFETY: the SID was initialised above and lives through the call;
        // a null token handle asks for the effective token.
        let checked = unsafe {
            CheckTokenMembership(null_mut(), administrators.as_mut_ptr().cast(), &mut member)
        };
        if checked == 0 {
            return Err(format!(
                "CheckTokenMembership failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(member != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::{ElevationCheck, TokenElevation};

    #[test]
    fn elevation_probe_returns_a_boolean_without_error() {
        // The value depends on the developer shell; the contract is only that
        // the read-only probe succeeds.
        let _ = TokenElevation.is_elevated().expect("token is readable");
    }
}
