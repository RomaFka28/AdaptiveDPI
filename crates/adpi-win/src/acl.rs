//! Shared safe Win32 ACL/ACE parser with strict bounds checking.
//!
//! All Win32 ACL readers in `adpi-win` (`owner_file`, `ipc_server`,
//! `installer_windows::security`) share this module instead of casting raw `GetAce`
//! pointers directly to `ACCESS_ALLOWED_ACE`.

use std::ffi::c_void;
use std::fmt;
use std::mem::size_of;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAclInformation, IsValidSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, PSID,
};
use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;

/// Maximum sub-authority count defined by the Win32 `SID` layout.
const SID_MAX_SUB_AUTHORITIES: usize = 15;
/// Minimum byte length of a Win32 `SID` (`Revision` + `SubAuthorityCount` + 6-byte authority).
const MIN_SID_BYTES: usize = 8;

/// One parsed ACE from an ACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ParsedAce {
    /// Plain `ACCESS_ALLOWED_ACE_TYPE` entry.
    Allow {
        /// Trustee SID in canonical string form.
        sid: String,
        /// Access mask.
        mask: u32,
        /// Raw `ACE_HEADER.AceFlags`.
        flags: u8,
    },
    /// Any other ACE type (deny, audit, object, callback, etc.).
    Other {
        /// Raw `ACE_HEADER.AceType`.
        ace_type: u8,
        /// Raw `ACE_HEADER.AceFlags`.
        flags: u8,
    },
}

/// Parsed ACL contents and header ACE count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedAcl {
    /// Total number of ACE entries reported for the ACL.
    pub(crate) ace_count: u32,
    /// Parsed ACE entries in ACL order.
    pub(crate) aces: Vec<ParsedAce>,
}

/// Failure when validating or parsing a Win32 ACL buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AclParseError {
    /// A Win32 API call failed.
    Win32 {
        /// API operation name.
        operation: &'static str,
        /// `GetLastError` value.
        code: u32,
    },
    /// The ACL pointer was null.
    NullAcl,
    /// The ACL buffer is shorter than `size_of::<ACL>()`.
    TruncatedAclHeader,
    /// `ACL.AclSize` or `ACL_SIZE_INFORMATION.AclBytesInUse` is invalid.
    InvalidAclSize {
        /// `ACL.AclSize` field.
        declared: u16,
        /// `ACL_SIZE_INFORMATION.AclBytesInUse` (or available slice length).
        bytes_in_use: u32,
    },
    /// Remaining ACL bytes cannot hold an `ACE_HEADER`.
    TruncatedAceHeader {
        /// Zero-based ACE index.
        index: u32,
        /// Byte offset inside the ACL.
        offset: usize,
        /// Effective ACL byte bound.
        acl_size: usize,
    },
    /// `ACE_HEADER.AceSize` is smaller than `size_of::<ACE_HEADER>()`.
    InvalidAceSize {
        /// Zero-based ACE index.
        index: u32,
        /// Declared `AceSize`.
        ace_size: u16,
    },
    /// `offset + AceSize` exceeds the ACL buffer bound.
    AceOutOfBounds {
        /// Zero-based ACE index.
        index: u32,
        /// Byte offset inside the ACL.
        offset: usize,
        /// Declared `AceSize`.
        ace_size: u16,
        /// Effective ACL byte bound.
        acl_size: usize,
    },
    /// An `ACCESS_ALLOWED_ACE_TYPE` entry is smaller than `size_of::<ACCESS_ALLOWED_ACE>()`.
    TruncatedAllowAce {
        /// Zero-based ACE index.
        index: u32,
        /// Declared `AceSize`.
        ace_size: u16,
    },
    /// The SID inside an `ACCESS_ALLOWED_ACE` is truncated or invalid.
    InvalidSidInAce {
        /// Zero-based ACE index.
        index: u32,
    },
}

impl fmt::Display for AclParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Win32 { operation, code } => {
                write!(f, "{operation} failed with Win32 error {code}")
            }
            Self::NullAcl => f.write_str("ACL pointer is null"),
            Self::TruncatedAclHeader => f.write_str("ACL buffer is shorter than ACL header"),
            Self::InvalidAclSize {
                declared,
                bytes_in_use,
            } => write!(
                f,
                "invalid ACL size (declared {declared}, bytes_in_use {bytes_in_use})"
            ),
            Self::TruncatedAceHeader {
                index,
                offset,
                acl_size,
            } => write!(
                f,
                "ACE {index} header at offset {offset} exceeds ACL size {acl_size}"
            ),
            Self::InvalidAceSize { index, ace_size } => {
                write!(f, "ACE {index} has invalid size {ace_size}")
            }
            Self::AceOutOfBounds {
                index,
                offset,
                ace_size,
                acl_size,
            } => write!(
                f,
                "ACE {index} ({offset} + {ace_size}) exceeds ACL size {acl_size}"
            ),
            Self::TruncatedAllowAce { index, ace_size } => write!(
                f,
                "allow ACE {index} size {ace_size} is smaller than ACCESS_ALLOWED_ACE"
            ),
            Self::InvalidSidInAce { index } => {
                write!(f, "allow ACE {index} contains a truncated or invalid SID")
            }
        }
    }
}

impl std::error::Error for AclParseError {}

/// Parses an ACL obtained from a Win32 security descriptor.
///
/// # Safety
///
/// If non-null, `dacl` must point to a valid Win32 `ACL` whose backing allocation
/// remains alive and immutable for the duration of this call.
pub(crate) unsafe fn read_win32_acl(dacl: *const ACL) -> Result<ParsedAcl, AclParseError> {
    if dacl.is_null() {
        return Err(AclParseError::NullAcl);
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: caller guarantees `dacl` points to a valid `ACL` and `info` is writable.
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(AclParseError::Win32 {
            operation: "GetAclInformation",
            // SAFETY: GetLastError takes no arguments.
            code: unsafe { GetLastError() },
        });
    }
    // SAFETY: `dacl` is a valid `ACL` header.
    let acl_header = unsafe { std::ptr::read_unaligned(dacl) };
    let declared_size = usize::from(acl_header.AclSize);
    let bytes_in_use =
        usize::try_from(info.AclBytesInUse).map_err(|_| AclParseError::InvalidAclSize {
            declared: acl_header.AclSize,
            bytes_in_use: info.AclBytesInUse,
        })?;
    if declared_size < size_of::<ACL>()
        || bytes_in_use < size_of::<ACL>()
        || bytes_in_use > declared_size
    {
        return Err(AclParseError::InvalidAclSize {
            declared: acl_header.AclSize,
            bytes_in_use: info.AclBytesInUse,
        });
    }
    // SAFETY: `GetAclInformation` verified `bytes_in_use <= AclSize`, and `dacl`
    // is valid for at least `AclSize` bytes.
    let bytes = unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), bytes_in_use) };
    parse_acl_bytes_with_count(bytes, info.AceCount)
}

/// Parses a raw ACL byte buffer using `ACL.AceCount`.
#[cfg(test)]
pub(crate) fn parse_acl_bytes(bytes: &[u8]) -> Result<ParsedAcl, AclParseError> {
    if bytes.len() < size_of::<ACL>() {
        return Err(AclParseError::TruncatedAclHeader);
    }
    // SAFETY: `bytes.len() >= size_of::<ACL>()`.
    let acl_header = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<ACL>()) };
    parse_acl_bytes_with_count(bytes, u32::from(acl_header.AceCount))
}

fn parse_acl_bytes_with_count(bytes: &[u8], ace_count: u32) -> Result<ParsedAcl, AclParseError> {
    if bytes.len() < size_of::<ACL>() {
        return Err(AclParseError::TruncatedAclHeader);
    }
    // SAFETY: `bytes.len() >= size_of::<ACL>()`.
    let acl_header = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<ACL>()) };
    let declared_size = usize::from(acl_header.AclSize);
    if declared_size < size_of::<ACL>() {
        return Err(AclParseError::InvalidAclSize {
            declared: acl_header.AclSize,
            bytes_in_use: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
        });
    }
    let acl_size = bytes.len().min(declared_size);

    let mut aces = Vec::with_capacity(usize::try_from(ace_count).unwrap_or(0).min(1024));
    let mut offset = size_of::<ACL>();
    for index in 0..ace_count {
        let Some(header_end) = offset.checked_add(size_of::<ACE_HEADER>()) else {
            return Err(AclParseError::TruncatedAceHeader {
                index,
                offset,
                acl_size,
            });
        };
        if header_end > acl_size {
            return Err(AclParseError::TruncatedAceHeader {
                index,
                offset,
                acl_size,
            });
        }
        // SAFETY: `offset + size_of::<ACE_HEADER>() <= acl_size <= bytes.len()`.
        let header_ptr: *const ACE_HEADER =
            unsafe { bytes.as_ptr().add(offset).cast::<ACE_HEADER>() };
        // SAFETY: `header_ptr` points to `size_of::<ACE_HEADER>()` readable bytes.
        let header = unsafe { std::ptr::read_unaligned(header_ptr) };

        let ace_size = usize::from(header.AceSize);
        if ace_size < size_of::<ACE_HEADER>() {
            return Err(AclParseError::InvalidAceSize {
                index,
                ace_size: header.AceSize,
            });
        }
        let Some(next_offset) = offset.checked_add(ace_size) else {
            return Err(AclParseError::AceOutOfBounds {
                index,
                offset,
                ace_size: header.AceSize,
                acl_size,
            });
        };
        if next_offset > acl_size {
            return Err(AclParseError::AceOutOfBounds {
                index,
                offset,
                ace_size: header.AceSize,
                acl_size,
            });
        }

        if u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE {
            if ace_size < size_of::<ACCESS_ALLOWED_ACE>() {
                return Err(AclParseError::TruncatedAllowAce {
                    index,
                    ace_size: header.AceSize,
                });
            }
            let ace_ptr: *const ACCESS_ALLOWED_ACE = header_ptr.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: `AceType == ACCESS_ALLOWED_ACE_TYPE`, `ace_size >= size_of::<ACCESS_ALLOWED_ACE>()`,
            // and `offset + ace_size <= acl_size <= bytes.len()`.
            let ace = unsafe { std::ptr::read_unaligned(ace_ptr) };
            let sid_offset = offset + std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            let sid = sid_bytes_to_string(&bytes[sid_offset..next_offset])
                .map_err(|()| AclParseError::InvalidSidInAce { index })?;
            aces.push(ParsedAce::Allow {
                sid,
                mask: ace.Mask,
                flags: header.AceFlags,
            });
        } else {
            aces.push(ParsedAce::Other {
                ace_type: header.AceType,
                flags: header.AceFlags,
            });
        }

        offset = next_offset;
    }

    Ok(ParsedAcl { ace_count, aces })
}

fn sid_bytes_to_string(sid_bytes: &[u8]) -> Result<String, ()> {
    if sid_bytes.len() < MIN_SID_BYTES {
        return Err(());
    }
    let sub_auth_count = usize::from(sid_bytes[1]);
    if sub_auth_count > SID_MAX_SUB_AUTHORITIES {
        return Err(());
    }
    let sid_len = MIN_SID_BYTES + 4 * sub_auth_count;
    if sid_len > sid_bytes.len() {
        return Err(());
    }
    let mut aligned = [0u32; 17];
    // SAFETY: `aligned` is 68 bytes (4-byte aligned) and `sid_len <= 68`.
    unsafe {
        std::ptr::copy_nonoverlapping(
            sid_bytes.as_ptr(),
            aligned.as_mut_ptr().cast::<u8>(),
            sid_len,
        );
    }
    let psid = aligned.as_mut_ptr().cast::<c_void>() as PSID;
    // SAFETY: `psid` is 4-byte aligned and holds `sid_len` valid bytes.
    unsafe { sid_to_string(psid) }.map_err(|_| ())
}

/// Converts a Win32 `PSID` into its canonical string representation.
///
/// # Safety
///
/// `sid` must be null or point to a readable Win32 `SID`.
pub(crate) unsafe fn sid_to_string(sid: PSID) -> Result<String, u32> {
    if sid.is_null() {
        return Err(windows_sys::Win32::Foundation::ERROR_INVALID_SID);
    }
    // SAFETY: caller guarantees `sid` points to a readable SID.
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(windows_sys::Win32::Foundation::ERROR_INVALID_SID);
    }
    let mut raw = null_mut();
    // SAFETY: `sid` is valid and `raw` is freed via `LocalFree` below.
    if unsafe { ConvertSidToStringSidW(sid, &mut raw) } == 0 {
        // SAFETY: GetLastError takes no arguments.
        return Err(unsafe { GetLastError() });
    }
    if raw.is_null() {
        return Err(windows_sys::Win32::Foundation::ERROR_INVALID_SID);
    }
    let mut length = 0usize;
    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
    while unsafe { *raw.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `raw` is valid for `length` UTF-16 code units.
    let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, length) });
    // SAFETY: `raw` was allocated by `ConvertSidToStringSidW`.
    unsafe { LocalFree(raw.cast::<c_void>() as HLOCAL) };
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_acl_bytes(acl_size: u16, ace_count: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(size_of::<ACL>() + body.len());
        bytes.push(2); // AclRevision = ACL_REVISION
        bytes.push(0); // Sbz1
        bytes.extend_from_slice(&acl_size.to_le_bytes());
        bytes.extend_from_slice(&ace_count.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
        bytes.extend_from_slice(body);
        bytes
    }

    fn system_sid_bytes() -> Vec<u8> {
        // S-1-5-18: Revision=1, SubAuthorityCount=1, Authority=5 (NT), SubAuth[0]=18
        let mut sid = vec![1u8, 1u8, 0, 0, 0, 0, 0, 5];
        sid.extend_from_slice(&18u32.to_le_bytes());
        sid
    }

    fn build_ace_bytes(ace_type: u8, ace_flags: u8, ace_size: u16, payload: &[u8]) -> Vec<u8> {
        let mut ace = Vec::with_capacity(4 + payload.len());
        ace.push(ace_type);
        ace.push(ace_flags);
        ace.extend_from_slice(&ace_size.to_le_bytes());
        ace.extend_from_slice(payload);
        ace
    }

    #[test]
    fn parses_valid_allow_and_other_aces() {
        let sid = system_sid_bytes();
        let allow_size = u16::try_from(4 + 4 + sid.len()).unwrap();
        let mut allow_payload = Vec::new();
        allow_payload.extend_from_slice(&0x001F_01FFu32.to_le_bytes());
        allow_payload.extend_from_slice(&sid);
        let allow_ace = build_ace_bytes(
            ACCESS_ALLOWED_ACE_TYPE as u8,
            0x03,
            allow_size,
            &allow_payload,
        );
        let deny_ace = build_ace_bytes(1, 0x00, 16, &[0u8; 12]); // ACCESS_DENIED_ACE_TYPE

        let mut body = Vec::new();
        body.extend_from_slice(&allow_ace);
        body.extend_from_slice(&deny_ace);
        let total = u16::try_from(size_of::<ACL>() + body.len()).unwrap();
        let raw = build_acl_bytes(total, 2, &body);

        let parsed = parse_acl_bytes(&raw).expect("valid ACL parses");
        assert_eq!(parsed.ace_count, 2);
        assert_eq!(
            parsed.aces,
            vec![
                ParsedAce::Allow {
                    sid: "S-1-5-18".to_owned(),
                    mask: 0x001F_01FF,
                    flags: 0x03,
                },
                ParsedAce::Other {
                    ace_type: 1,
                    flags: 0x00,
                },
            ]
        );
    }

    #[test]
    fn rejects_truncated_acl_header() {
        assert_eq!(
            parse_acl_bytes(&[0u8; 4]),
            Err(AclParseError::TruncatedAclHeader)
        );
    }

    #[test]
    fn rejects_truncated_ace_header() {
        // AceCount=1, AclSize=10 (only 2 bytes left after 8-byte ACL header)
        let raw = build_acl_bytes(10, 1, &[0u8; 2]);
        assert_eq!(
            parse_acl_bytes(&raw),
            Err(AclParseError::TruncatedAceHeader {
                index: 0,
                offset: 8,
                acl_size: 10,
            })
        );
    }

    #[test]
    fn rejects_ace_with_size_smaller_than_header() {
        let ace = build_ace_bytes(ACCESS_ALLOWED_ACE_TYPE as u8, 0, 2, &[]);
        let raw = build_acl_bytes(12, 1, &ace);
        assert_eq!(
            parse_acl_bytes(&raw),
            Err(AclParseError::InvalidAceSize {
                index: 0,
                ace_size: 2,
            })
        );
    }

    #[test]
    fn rejects_ace_extending_past_acl_size() {
        // ACE declares AceSize=24, but ACL buffer only has 16 bytes.
        let ace = build_ace_bytes(ACCESS_ALLOWED_ACE_TYPE as u8, 0, 24, &[0u8; 4]);
        let raw = build_acl_bytes(16, 1, &ace);
        assert_eq!(
            parse_acl_bytes(&raw),
            Err(AclParseError::AceOutOfBounds {
                index: 0,
                offset: 8,
                ace_size: 24,
                acl_size: 16,
            })
        );
    }

    #[test]
    fn rejects_short_allow_ace_smaller_than_access_allowed_ace() {
        // AceSize=8 satisfies ACE_HEADER (4) and fits in ACL (16), but is < size_of::<ACCESS_ALLOWED_ACE>() (12).
        let ace = build_ace_bytes(ACCESS_ALLOWED_ACE_TYPE as u8, 0, 8, &[0u8; 4]);
        let raw = build_acl_bytes(16, 1, &ace);
        assert_eq!(
            parse_acl_bytes(&raw),
            Err(AclParseError::TruncatedAllowAce {
                index: 0,
                ace_size: 8,
            })
        );
    }

    #[test]
    fn rejects_allow_ace_with_truncated_sid() {
        // AceSize=12 equals size_of::<ACCESS_ALLOWED_ACE>(), leaving only 4 bytes for SID (< 8 bytes).
        let ace = build_ace_bytes(ACCESS_ALLOWED_ACE_TYPE as u8, 0, 12, &[0u8; 8]);
        let raw = build_acl_bytes(20, 1, &ace);
        assert_eq!(
            parse_acl_bytes(&raw),
            Err(AclParseError::InvalidSidInAce { index: 0 })
        );

        // AceSize=16 leaves 8 bytes for SID, but SubAuthorityCount=2 requires 16 bytes.
        let mut payload = vec![0u8; 4]; // Mask
        payload.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5]); // SID header claiming 2 subauthorities
        let ace = build_ace_bytes(ACCESS_ALLOWED_ACE_TYPE as u8, 0, 16, &payload);
        let raw = build_acl_bytes(24, 1, &ace);
        assert_eq!(
            parse_acl_bytes(&raw),
            Err(AclParseError::InvalidSidInAce { index: 0 })
        );
    }

    #[test]
    fn parses_unaligned_acl_buffer_and_rejects_null_pointer() {
        let sid = system_sid_bytes();
        let allow_size = u16::try_from(4 + 4 + sid.len()).unwrap();
        let mut allow_payload = Vec::new();
        allow_payload.extend_from_slice(&0x0012_0089u32.to_le_bytes());
        allow_payload.extend_from_slice(&sid);
        let allow_ace = build_ace_bytes(
            ACCESS_ALLOWED_ACE_TYPE as u8,
            0x00,
            allow_size,
            &allow_payload,
        );
        let total = u16::try_from(size_of::<ACL>() + allow_ace.len()).unwrap();
        let aligned = build_acl_bytes(total, 1, &allow_ace);

        let mut unaligned = vec![0xAAu8];
        unaligned.extend_from_slice(&aligned);
        let parsed = parse_acl_bytes(&unaligned[1..]).expect("unaligned ACL parses safely");
        assert_eq!(
            parsed.aces,
            vec![ParsedAce::Allow {
                sid: "S-1-5-18".to_owned(),
                mask: 0x0012_0089,
                flags: 0x00,
            }]
        );

        // SAFETY: null pointer check must fail closed without dereferencing.
        assert_eq!(
            unsafe { read_win32_acl(std::ptr::null()) },
            Err(AclParseError::NullAcl)
        );
    }
}
