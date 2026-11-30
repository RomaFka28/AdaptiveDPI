//! File hashing through the Windows CNG provider.
//!
//! Only SHA-256 of a file is exposed. The hash is an integrity binding for
//! evidence, not an authentication primitive.
//!
//! Residual TOCTOU: the hash binds the file bytes at hash time, and a swap
//! between the pre-use re-hash and the subsequent open or spawn is not
//! re-detected. Callers narrow the window by re-hashing immediately before
//! first use, but the check cannot close it on a mutable filesystem.

use std::path::Path;

/// Computes the pinned SHA-256 of a file.
pub trait FileHasher {
    /// Hashes the file and returns lowercase hexadecimal.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when the file cannot be read or hashed.
    fn sha256_file(&self, path: &Path) -> Result<String, String>;
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::io::Read;
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::STATUS_SUCCESS;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
        BCryptGenRandom, BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE,
        BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALGORITHM, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };

    use super::FileHasher;
    use crate::text::{display_path, hex_lower};

    const CHUNK_BYTES: usize = 64 * 1024;
    const DIGEST_BYTES: usize = 32;

    /// Production hasher backed by CNG.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct CngHasher;

    impl FileHasher for CngHasher {
        fn sha256_file(&self, path: &Path) -> Result<String, String> {
            let mut file = File::open(path)
                .map_err(|error| format!("cannot open '{}': {error}", display_path(path)))?;
            let algorithm = Algorithm::open()?;
            let mut hash = Hash::create(algorithm.0)?;
            let mut buffer = [0u8; CHUNK_BYTES];
            loop {
                let read = file
                    .read(&mut buffer)
                    .map_err(|error| format!("cannot read '{}': {error}", display_path(path)))?;
                if read == 0 {
                    break;
                }
                hash.update(&buffer[..read])?;
            }
            let digest = hash.finish()?;
            Ok(hex_lower(&digest))
        }
    }

    /// Fills a buffer with operating-system random bytes.
    ///
    /// # Errors
    ///
    /// Returns an ASCII message when CNG rejects the request.
    pub fn random_fill(buffer: &mut [u8]) -> Result<(), String> {
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                buffer.as_mut_ptr(),
                u32::try_from(buffer.len()).map_err(|_| "random buffer is too large".to_owned())?,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != STATUS_SUCCESS {
            return Err(format!("BCryptGenRandom failed with status {status:#010x}"));
        }
        Ok(())
    }

    struct Algorithm(BCRYPT_ALG_HANDLE);

    impl Algorithm {
        fn open() -> Result<Self, String> {
            let mut handle: BCRYPT_ALG_HANDLE = null_mut();
            // SAFETY: the algorithm name is a static NUL-terminated wide
            // string and the output handle is written only on success.
            let status = unsafe {
                BCryptOpenAlgorithmProvider(&mut handle, BCRYPT_SHA256_ALGORITHM, null_mut(), 0)
            };
            if status != STATUS_SUCCESS || handle.is_null() {
                return Err(format!(
                    "BCryptOpenAlgorithmProvider failed with status {status:#010x}"
                ));
            }
            Ok(Self(handle))
        }
    }

    impl Drop for Algorithm {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by Algorithm::open and closes once.
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }

    struct Hash(BCRYPT_HASH_HANDLE);

    impl Hash {
        fn create(algorithm: BCRYPT_ALG_HANDLE) -> Result<Self, String> {
            let mut handle: BCRYPT_HASH_HANDLE = null_mut();
            // SAFETY: the algorithm handle is live; a null hash object lets CNG
            // allocate it and the output is written only on success.
            let status = unsafe {
                BCryptCreateHash(algorithm, &mut handle, null_mut(), 0, null_mut(), 0, 0)
            };
            if status != STATUS_SUCCESS || handle.is_null() {
                return Err(format!(
                    "BCryptCreateHash failed with status {status:#010x}"
                ));
            }
            Ok(Self(handle))
        }

        fn update(&mut self, bytes: &[u8]) -> Result<(), String> {
            let length =
                u32::try_from(bytes.len()).map_err(|_| "hash chunk is too large".to_owned())?;
            // SAFETY: the hash handle is live and the slice is valid for
            // exactly `length` bytes.
            let status = unsafe { BCryptHashData(self.0, bytes.as_ptr(), length, 0) };
            if status != STATUS_SUCCESS {
                return Err(format!("BCryptHashData failed with status {status:#010x}"));
            }
            Ok(())
        }

        fn finish(&mut self) -> Result<[u8; DIGEST_BYTES], String> {
            let mut digest = [0u8; DIGEST_BYTES];
            // SAFETY: the hash handle is live and the output buffer is exactly
            // one SHA-256 digest.
            let status = unsafe {
                BCryptFinishHash(
                    self.0,
                    digest.as_mut_ptr(),
                    u32::try_from(digest.len()).unwrap_or(0),
                    0,
                )
            };
            if status != STATUS_SUCCESS {
                return Err(format!(
                    "BCryptFinishHash failed with status {status:#010x}"
                ));
            }
            Ok(digest)
        }
    }

    impl Drop for Hash {
        fn drop(&mut self) {
            // SAFETY: the handle was created by Hash::create and closes once.
            unsafe {
                BCryptDestroyHash(self.0);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::{random_fill, CngHasher};
        use crate::hash::FileHasher;

        static NEXT: AtomicU64 = AtomicU64::new(0);

        fn temp_file(bytes: &[u8]) -> PathBuf {
            let unique = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "adpi-window-hash-{}-{unique}.bin",
                std::process::id()
            ));
            fs::write(&path, bytes).expect("write fixture");
            path
        }

        #[test]
        fn known_sha256_vector() {
            let path = temp_file(b"abc");
            let digest = CngHasher.sha256_file(&path).expect("hash");
            assert_eq!(
                digest,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
            let _ = fs::remove_file(path);
        }

        #[test]
        fn empty_file_vector() {
            let path = temp_file(b"");
            let digest = CngHasher.sha256_file(&path).expect("hash");
            assert_eq!(
                digest,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
            let _ = fs::remove_file(path);
        }

        #[test]
        fn missing_file_is_an_error() {
            let path = std::env::temp_dir().join("adpi-window-hash-missing-file.bin");
            let error = CngHasher.sha256_file(&path).expect_err("missing file");
            assert!(error.contains("cannot open"));
        }

        #[test]
        fn random_bytes_are_not_all_zero() {
            let mut buffer = [0u8; 32];
            random_fill(&mut buffer).expect("random");
            assert!(buffer.iter().any(|byte| *byte != 0));
        }
    }
}

#[cfg(windows)]
pub use imp::{random_fill, CngHasher};

/// Generates a 16-byte nonce as 32 lowercase hexadecimal characters.
///
/// # Errors
///
/// Returns an ASCII message when the operating system random source fails.
#[cfg(windows)]
pub fn random_nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    imp::random_fill(&mut bytes)?;
    Ok(crate::text::hex_lower(&bytes))
}
