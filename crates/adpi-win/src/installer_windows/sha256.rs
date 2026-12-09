//! SHA-256 hashing through Windows CNG for the installer.

use std::fs::File as StdFile;
use std::io::Read;
use std::mem::size_of;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptGetProperty, BCryptHash, BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE,
    BCRYPT_HASH_HANDLE, BCRYPT_OBJECT_LENGTH, BCRYPT_SHA256_ALGORITHM,
};
use windows_sys::Win32::Storage::FileSystem::ReadFile;

use super::{io_error, require_regular_file_path};
use crate::service_manager::ServiceControlError;

/// Computes the SHA-256 and size of a regular file through Windows CNG.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] for a missing, non-regular or reparse
/// file, or when a CNG call fails.
pub fn sha256_file_hex(path: &Path) -> Result<(String, u64), ServiceControlError> {
    require_regular_file_path(path, "file")?;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| io_error(format!("{} cannot be inspected: {error}", path.display())))?;
    let size = metadata.len();
    let mut file = StdFile::open(path)
        .map_err(|error| io_error(format!("{} cannot be opened: {error}", path.display())))?;
    let digest = sha256_reader(&mut file, &path.display().to_string())?;
    Ok((digest, size))
}

struct HandleReader(HANDLE);

impl Read for HandleReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut read = 0u32;
        // SAFETY: the handle is open and the buffer is valid for its length.
        let ok = unsafe {
            ReadFile(
                self.0,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(read as usize)
    }
}

pub(super) fn sha256_handle(handle: HANDLE, label: &str) -> Result<String, ServiceControlError> {
    let mut reader = HandleReader(handle);
    sha256_reader(&mut reader, label)
}

fn sha256_reader<R: Read>(reader: &mut R, label: &str) -> Result<String, ServiceControlError> {
    let mut algorithm: BCRYPT_ALG_HANDLE = null_mut();
    // SAFETY: the algorithm name is a static NUL-terminated wide string and the
    // out-handle is valid. The handle is closed by the guard below.
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_SHA256_ALGORITHM, null(), 0) };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptOpenAlgorithmProvider failed with status {status}"
        )));
    }
    let algorithm = AlgorithmGuard(algorithm);

    let mut object_length = 0u32;
    let mut returned = 0u32;
    // SAFETY: the property name is a static wide string, the output buffer is
    // one u32 and the result pointer is valid.
    let status = unsafe {
        BCryptGetProperty(
            algorithm.0,
            BCRYPT_OBJECT_LENGTH,
            (&mut object_length as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut returned,
            0,
        )
    };
    if status < 0 || object_length == 0 {
        return Err(io_error(format!(
            "BCryptGetProperty failed with status {status}"
        )));
    }

    let mut object = vec![0u8; object_length as usize];
    let mut hash: BCRYPT_HASH_HANDLE = null_mut();
    // SAFETY: the algorithm handle is open, the object buffer has exactly the
    // requested length, and the out-handle is valid.
    let status = unsafe {
        BCryptCreateHash(
            algorithm.0,
            &mut hash,
            object.as_mut_ptr(),
            object_length,
            null(),
            0,
            0,
        )
    };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptCreateHash failed with status {status}"
        )));
    }
    let hash = HashGuard(hash);

    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| io_error(format!("{label} cannot be read: {error}")))?;
        if read == 0 {
            break;
        }
        // SAFETY: the hash handle is open and the buffer prefix holds read
        // bytes.
        let status = unsafe { BCryptHashData(hash.0, buffer[..read].as_ptr(), read as u32, 0) };
        if status < 0 {
            return Err(io_error(format!(
                "BCryptHashData failed with status {status}"
            )));
        }
    }

    let mut digest = [0u8; 32];
    // SAFETY: the hash handle is open and the output buffer is 32 bytes.
    let status = unsafe { BCryptFinishHash(hash.0, digest.as_mut_ptr(), digest.len() as u32, 0) };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptFinishHash failed with status {status}"
        )));
    }
    Ok(hex_lower(&digest))
}

/// Computes the SHA-256 of an in-memory byte slice through Windows CNG.
///
/// # Errors
///
/// Returns [ServiceControlError::Io] when a CNG call fails or the input is too
/// large for a single BCryptHash call.
pub fn sha256_bytes_hex(bytes: &[u8]) -> Result<(String, u64), ServiceControlError> {
    let length =
        u32::try_from(bytes.len()).map_err(|_| io_error("the SHA-256 input is too large"))?;
    let mut algorithm: BCRYPT_ALG_HANDLE = null_mut();
    // SAFETY: the algorithm name is a static NUL-terminated wide string and the
    // out-handle is valid. The handle is closed by the guard below.
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut algorithm, BCRYPT_SHA256_ALGORITHM, null(), 0) };
    if status < 0 {
        return Err(io_error(format!(
            "BCryptOpenAlgorithmProvider failed with status {status}"
        )));
    }
    let algorithm = AlgorithmGuard(algorithm);
    let mut digest = [0u8; 32];
    // SAFETY: the algorithm handle is open, the input buffer holds length
    // bytes and the output buffer is 32 bytes.
    let status = unsafe {
        BCryptHash(
            algorithm.0,
            null(),
            0,
            bytes.as_ptr(),
            length,
            digest.as_mut_ptr(),
            digest.len() as u32,
        )
    };
    if status < 0 {
        return Err(io_error(format!("BCryptHash failed with status {status}")));
    }
    Ok((hex_lower(&digest), u64::from(length)))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 0x0f) as usize] as char);
    }
    text
}

struct AlgorithmGuard(BCRYPT_ALG_HANDLE);

impl Drop for AlgorithmGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns the algorithm handle and closes it once.
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}

struct HashGuard(BCRYPT_HASH_HANDLE);

impl Drop for HashGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the guard owns the hash handle and destroys it once.
            unsafe {
                BCryptDestroyHash(self.0);
            }
        }
    }
}
