//! Windows update support: CNG P-256 signature verification and WinHTTP GET.
//!
//! The updater verifies a detached release attestation and downloads release
//! metadata over HTTPS. Both primitives live here because they are the only
//! parts that need the Windows ABI:
//!
//! * [`verify_p256_sha256_hex`] checks an ECDSA P-256 / SHA-256 signature with
//!   CNG. The wire format is fixed: a raw 64-byte R || S signature and an
//!   uncompressed 65-byte SEC1 public point, both as hexadecimal text.
//! * [`https_get`] performs bounded GET requests with WinHTTP. Automatic
//!   redirects, authentication and cookies are disabled; a single explicit
//!   301/302/303/307/308 hop to the pinned GitHub object host may follow, and
//!   the body is capped at [`MAX_HTTPS_BODY_BYTES`].
//!
//! No key material, credential or network request is created by this module
//! unless its caller explicitly asks for a verification or a GET. Everything
//! is fail-closed: a malformed point, a foreign host or a response above the
//! cap is refused rather than guessed at.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_INSUFFICIENT_BUFFER, STATUS_INVALID_SIGNATURE, STATUS_SUCCESS,
};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts, ERROR_WINHTTP_HEADER_NOT_FOUND,
    INTERNET_DEFAULT_HTTPS_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ADDREQ_FLAG_ADD,
    WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_DISABLE_AUTHENTICATION, WINHTTP_DISABLE_COOKIES,
    WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE, WINHTTP_OPTION_DISABLE_FEATURE,
    WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_LOCATION, WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptDestroyKey,
    BCryptFinishHash, BCryptHashData, BCryptImportKeyPair, BCryptOpenAlgorithmProvider,
    BCryptVerifySignature, BCRYPT_ECCKEY_BLOB, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM,
    BCRYPT_ECDSA_PUBLIC_P256_MAGIC, BCRYPT_SHA256_ALGORITHM,
};

/// Exact length of a raw ECDSA P-256 signature (R || S).
pub const P256_SIGNATURE_BYTES: usize = 64;
/// Exact length of an uncompressed SEC1 P-256 public point (04 || X || Y).
pub const P256_PUBLIC_KEY_BYTES: usize = 65;
/// Coordinate length of a P-256 point.
const P256_COORDINATE_BYTES: usize = 32;
/// Maximum body size accepted from one HTTPS response (32 MiB).
pub const MAX_HTTPS_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Total wall-clock deadline for one HTTPS request.
pub const HTTPS_TOTAL_DEADLINE: Duration = Duration::from_secs(120);
/// Resolver timeout passed to WinHttpSetTimeouts.
const RESOLVE_TIMEOUT_MS: i32 = 10_000;
/// Connect timeout passed to WinHttpSetTimeouts.
const CONNECT_TIMEOUT_MS: i32 = 10_000;
/// Send timeout passed to WinHttpSetTimeouts.
const SEND_TIMEOUT_MS: i32 = 30_000;
/// Receive timeout passed to WinHttpSetTimeouts.
const RECEIVE_TIMEOUT_MS: i32 = 30_000;
/// Fixed User-Agent of the updater transport.
const USER_AGENT: &str = "AdaptiveDPI-Updater/0.1";
/// Fixed Accept header of the updater transport.
const ACCEPT_HEADER: &str = "Accept: application/vnd.github+json\r\n";
/// Pinned release index endpoint; the only api.github.com URL allowed.
const LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest";
/// Host of the pinned release index endpoint.
const RELEASE_INDEX_HOST: &str = "api.github.com";
/// Host of the pinned github.com release download space.
const GITHUB_HOST: &str = "github.com";
/// Path prefix of the pinned AdaptiveDPI release download space.
const GITHUB_RELEASE_DOWNLOAD_PATH: &str = "/RomaFka28/AdaptiveDPI/releases/download/";
/// Asset route of the pinned repository. A private repository serves its
/// assets only through this API endpoint, never through the download path.
const RELEASE_ASSET_API_PATH: &str = "/repos/RomaFka28/AdaptiveDPI/releases/assets/";
/// Deliberate GitHub object host that serves release download redirects.
/// Object hosts that may serve a redirected release asset. GitHub sends a
/// private asset either to the legacy object host or to its release-assets
/// host, depending on the repository; both are GitHub storage, never a third
/// party.
const OBJECT_HOSTS: [&str; 2] = [
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Maximum accepted URL length, shared by request URLs and Location values.
const MAX_URL_BYTES: usize = 4096;
/// Maximum number of explicit redirect hops (one object-host download hop).
const MAX_REDIRECT_HOPS: usize = 1;

/// Failure of a Windows update-support operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateSupportError {
    /// The signature text is not hexadecimal.
    InvalidSignatureHex(String),
    /// The signature does not decode to exactly 64 bytes.
    InvalidSignatureLength {
        /// Decoded byte length.
        length: usize,
    },
    /// The public key text is not hexadecimal.
    InvalidPublicKeyHex(String),
    /// The public key does not decode to exactly 65 bytes.
    InvalidPublicKeyLength {
        /// Decoded byte length.
        length: usize,
    },
    /// The public key is not an uncompressed SEC1 point.
    UnsupportedPublicKeyPoint {
        /// Leading point tag byte.
        tag: u8,
    },
    /// The message is too long to hash in one CNG call.
    MessageTooLong {
        /// Message length in bytes.
        length: usize,
    },
    /// CNG refused the public key blob.
    KeyImportFailed {
        /// NTSTATUS returned by BCryptImportKeyPair.
        status: i32,
    },
    /// CNG refused to hash the message.
    HashFailed {
        /// NTSTATUS returned by the hashing call.
        status: i32,
    },
    /// The signature does not match the message under the pinned key.
    SignatureRejected,
    /// The release bearer token is empty, too long or malformed.
    InvalidToken,
    /// The requested accept header is empty, too long or malformed.
    InvalidAcceptHeader,
    /// CNG refused the signature check for a reason other than a mismatch.
    VerifyFailed {
        /// NTSTATUS returned by BCryptVerifySignature.
        status: i32,
    },
    /// A CNG handle could not be opened.
    ProviderFailed {
        /// NTSTATUS returned by the CNG call.
        status: i32,
    },
    /// The URL is not a request the updater may perform.
    UrlRejected(String),
    /// A redirect Location is missing or violates the pinned release policy.
    RedirectRejected(String),
    /// A response redirected more than the single allowed hop.
    RedirectLimitExceeded,
    /// WinHTTP refused or failed an operation.
    WinHttp {
        /// WinHTTP function that failed.
        operation: &'static str,
        /// Error code returned by GetLastError.
        code: u32,
    },
    /// The response body exceeded the accepted cap.
    BodyTooLarge {
        /// Accepted body size.
        limit: usize,
    },
    /// The total request deadline elapsed.
    DeadlineExceeded,
    /// The HTTP status code does not fit the updater contract.
    InvalidStatus {
        /// Raw status code returned by WinHTTP.
        status: u32,
    },
}

impl std::fmt::Display for UpdateSupportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSignatureHex(reason) => {
                write!(f, "release signature is not hexadecimal: {reason}")
            }
            Self::InvalidSignatureLength { length } => write!(
                f,
                "release signature must be {P256_SIGNATURE_BYTES} bytes, got {length}"
            ),
            Self::InvalidPublicKeyHex(reason) => {
                write!(f, "release public key is not hexadecimal: {reason}")
            }
            Self::InvalidPublicKeyLength { length } => write!(
                f,
                "release public key must be {P256_PUBLIC_KEY_BYTES} bytes, got {length}"
            ),
            Self::UnsupportedPublicKeyPoint { tag } => write!(
                f,
                "release public key is not an uncompressed P-256 point (tag {tag:#04x})"
            ),
            Self::MessageTooLong { length } => {
                write!(
                    f,
                    "release statement of {length} bytes is too large to hash"
                )
            }
            Self::KeyImportFailed { status } => {
                write!(f, "release public key was refused by CNG ({status:#010x})")
            }
            Self::HashFailed { status } => {
                write!(f, "hashing the release statement failed ({status:#010x})")
            }
            Self::SignatureRejected => {
                f.write_str("release signature does not match the statement")
            }
            Self::InvalidToken => {
                f.write_str("release token is empty, too long or contains control characters")
            }
            Self::InvalidAcceptHeader => {
                f.write_str("accept header is empty, too long or contains control characters")
            }
            Self::VerifyFailed { status } => {
                write!(
                    f,
                    "CNG could not verify the release signature ({status:#010x})"
                )
            }
            Self::ProviderFailed { status } => {
                write!(f, "CNG provider could not be opened ({status:#010x})")
            }
            Self::UrlRejected(reason) => write!(f, "release URL was refused: {reason}"),
            Self::RedirectRejected(reason) => {
                write!(f, "release redirect was refused: {reason}")
            }
            Self::RedirectLimitExceeded => {
                f.write_str("release redirect exceeded the single allowed hop")
            }
            Self::WinHttp { operation, code } => {
                write!(f, "{operation} failed with WinHTTP error {code}")
            }
            Self::BodyTooLarge { limit } => {
                write!(f, "release response exceeds {limit} bytes")
            }
            Self::DeadlineExceeded => f.write_str("release request exceeded its deadline"),
            Self::InvalidStatus { status } => {
                write!(f, "release response has an invalid status code {status}")
            }
        }
    }
}

impl std::error::Error for UpdateSupportError {}

/// Verifies an ECDSA P-256 / SHA-256 signature with CNG.
///
/// Both the signature and the public key are hexadecimal text, accepted in
/// either case. The signature must be exactly 64 bytes (R || S, big-endian)
/// and the public key exactly 65 bytes (an uncompressed SEC1 point). The
/// message is hashed with SHA-256 before the CNG signature check; CNG handles
/// are released by their owners on every path, including errors.
pub fn verify_p256_sha256_hex(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<(), UpdateSupportError> {
    let signature = decode_hex(signature_hex).map_err(UpdateSupportError::InvalidSignatureHex)?;
    if signature.len() != P256_SIGNATURE_BYTES {
        return Err(UpdateSupportError::InvalidSignatureLength {
            length: signature.len(),
        });
    }
    let public_key = decode_hex(public_key_hex).map_err(UpdateSupportError::InvalidPublicKeyHex)?;
    if public_key.len() != P256_PUBLIC_KEY_BYTES {
        return Err(UpdateSupportError::InvalidPublicKeyLength {
            length: public_key.len(),
        });
    }
    let tag = public_key[0];
    if tag != 0x04 {
        return Err(UpdateSupportError::UnsupportedPublicKeyPoint { tag });
    }
    let message_len =
        u32::try_from(message.len()).map_err(|_| UpdateSupportError::MessageTooLong {
            length: message.len(),
        })?;

    let hash_algorithm = Algorithm::open(BCRYPT_SHA256_ALGORITHM)?;
    let digest = sha256(&hash_algorithm, message, message_len)?;

    let ecdsa_algorithm = Algorithm::open(BCRYPT_ECDSA_P256_ALGORITHM)?;
    let key = Key::import(&ecdsa_algorithm, &public_key)?;

    // SAFETY: every handle is live for the call, the digest is exactly 32
    // bytes, the signature is exactly 64 bytes and ECDSA takes no padding
    // info. The key handle was imported for this algorithm provider.
    let status = unsafe {
        BCryptVerifySignature(
            key.0,
            null(),
            digest.as_ptr(),
            digest.len() as u32,
            signature.as_ptr(),
            signature.len() as u32,
            0,
        )
    };
    match status {
        STATUS_SUCCESS => Ok(()),
        STATUS_INVALID_SIGNATURE => Err(UpdateSupportError::SignatureRejected),
        other => Err(UpdateSupportError::VerifyFailed { status: other }),
    }
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty() {
        return Err("value is empty".to_owned());
    }
    if text.len() % 2 != 0 {
        return Err(format!("{} hex characters is not a whole byte", text.len()));
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn hex_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("unexpected character {:?}", char::from(byte))),
    }
}

fn sha256(
    algorithm: &Algorithm,
    message: &[u8],
    message_len: u32,
) -> Result<[u8; P256_COORDINATE_BYTES], UpdateSupportError> {
    let mut handle: windows_sys::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE = null_mut();
    // SAFETY: the algorithm handle is live and the output handle is written
    // only on success. A null hash object lets CNG size it on the heap.
    let status = unsafe { BCryptCreateHash(algorithm.0, &mut handle, null_mut(), 0, null(), 0, 0) };
    if status != STATUS_SUCCESS {
        return Err(UpdateSupportError::HashFailed { status });
    }
    let hash = Hash(handle);
    // SAFETY: the hash handle is live and the message slice is valid for
    // message_len bytes; flags are zero for a plain SHA-256 hash.
    let status = unsafe { BCryptHashData(hash.0, message.as_ptr(), message_len, 0) };
    if status != STATUS_SUCCESS {
        return Err(UpdateSupportError::HashFailed { status });
    }
    let mut digest = [0u8; P256_COORDINATE_BYTES];
    // SAFETY: the hash handle is live and the output buffer is exactly the
    // 32-byte SHA-256 digest.
    let status = unsafe { BCryptFinishHash(hash.0, digest.as_mut_ptr(), digest.len() as u32, 0) };
    if status != STATUS_SUCCESS {
        return Err(UpdateSupportError::HashFailed { status });
    }
    Ok(digest)
}

/// RAII owner of a CNG algorithm provider handle.
struct Algorithm(windows_sys::Win32::Security::Cryptography::BCRYPT_ALG_HANDLE);

impl Algorithm {
    fn open(algorithm: windows_sys::core::PCWSTR) -> Result<Self, UpdateSupportError> {
        let mut handle = null_mut();
        // SAFETY: the algorithm identifier is a static NUL-terminated wide
        // string provided by windows-sys, and the output handle is written
        // only on success.
        let status = unsafe { BCryptOpenAlgorithmProvider(&mut handle, algorithm, null(), 0) };
        if status != STATUS_SUCCESS || handle.is_null() {
            return Err(UpdateSupportError::ProviderFailed { status });
        }
        Ok(Self(handle))
    }
}

impl Drop for Algorithm {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by Algorithm::open and is closed once.
        unsafe {
            BCryptCloseAlgorithmProvider(self.0, 0);
        }
    }
}

/// RAII owner of a CNG hash handle.
struct Hash(windows_sys::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE);

impl Drop for Hash {
    fn drop(&mut self) {
        // SAFETY: the handle was created by BCryptCreateHash and is destroyed
        // once, on every path including errors.
        unsafe {
            BCryptDestroyHash(self.0);
        }
    }
}

/// RAII owner of an imported CNG key handle.
struct Key(windows_sys::Win32::Security::Cryptography::BCRYPT_KEY_HANDLE);

impl Key {
    fn import(algorithm: &Algorithm, public_key: &[u8]) -> Result<Self, UpdateSupportError> {
        let mut blob = Vec::with_capacity(size_of::<BCRYPT_ECCKEY_BLOB>() + public_key.len());
        blob.extend_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
        blob.extend_from_slice(&(P256_COORDINATE_BYTES as u32).to_le_bytes());
        blob.extend_from_slice(&public_key[1..]);
        let mut handle = null_mut();
        // SAFETY: the blob starts with BCRYPT_ECCKEY_BLOB followed by X || Y,
        // its length matches the allocation, and the algorithm handle belongs
        // to the ECDSA P-256 provider.
        let status = unsafe {
            BCryptImportKeyPair(
                algorithm.0,
                null_mut(),
                BCRYPT_ECCPUBLIC_BLOB,
                &mut handle,
                blob.as_ptr(),
                blob.len() as u32,
                0,
            )
        };
        if status != STATUS_SUCCESS || handle.is_null() {
            return Err(UpdateSupportError::KeyImportFailed { status });
        }
        Ok(Self(handle))
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle was imported by Key::import and is destroyed once.
        unsafe {
            BCryptDestroyKey(self.0);
        }
    }
}

/// Dev-only ECDSA P-256 signing helper for the Task 16 dry run.
///
/// The module is compiled only with the `test-signer` feature. No production
/// build enables it: the feature is requested only by adpi-cli's
/// dev-dependencies, so a release build never contains this code. It generates
/// an ephemeral key inside the Windows CNG provider, exports the uncompressed
/// SEC1 public point and signs the canonical attestation bytes with the same
/// SHA-256 and ECDSA primitives the verifier uses. Private key material never
/// leaves the CNG provider, is never written to disk and is destroyed when the
/// key is dropped.
#[cfg(feature = "test-signer")]
#[allow(unsafe_code)]
pub mod test_signer {
    use std::fmt::Write as _;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::STATUS_SUCCESS;
    use windows_sys::Win32::Security::Cryptography::{
        BCryptExportKey, BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptSignHash,
        BCRYPT_ECCKEY_BLOB, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM,
        BCRYPT_SHA256_ALGORITHM,
    };

    use super::{
        sha256, Algorithm, Key, UpdateSupportError, P256_PUBLIC_KEY_BYTES, P256_SIGNATURE_BYTES,
    };

    /// Audit marker that must appear in every binary that links this module
    /// and never in a shipped one. Release evidence scans the executable for it.
    ///
    /// Declared as a `#[used]` static rather than a `const` on purpose: a
    /// constant referenced only from `debug_assert!` is optimised away when
    /// debug assertions are off, so a release build with this feature enabled
    /// would lose the marker and the release scan could report "absent" for
    /// an artifact that really carries the signer. `#[used]` keeps the bytes in
    /// the object file of every profile.
    #[used]
    pub static TEST_ONLY_MARKER: &str = "ADPI-TEST-ONLY-P256-SIGNER-NEVER-SHIP";

    /// Failure of the test-only signing helper.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum TestSignerError {
        /// A CNG call failed.
        Cng {
            /// CNG function that failed.
            operation: &'static str,
            /// NTSTATUS returned by the call.
            status: i32,
        },
        /// An exported point or produced signature had an unexpected size.
        UnexpectedLength {
            /// Value that was measured.
            value: &'static str,
            /// Measured length in bytes or hex characters.
            length: usize,
            /// Required length.
            expected: usize,
        },
        /// The message is too long to hash in one CNG call.
        MessageTooLong {
            /// Message length in bytes.
            length: usize,
        },
        /// A shared verifier helper refused the input.
        Support(UpdateSupportError),
    }

    impl std::fmt::Display for TestSignerError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Cng { operation, status } => {
                    write!(f, "{operation} failed ({status:#010x})")
                }
                Self::UnexpectedLength {
                    value,
                    length,
                    expected,
                } => write!(f, "{value} has {length} bytes instead of {expected}"),
                Self::MessageTooLong { length } => {
                    write!(f, "test statement of {length} bytes is too large to hash")
                }
                Self::Support(error) => write!(f, "{error}"),
            }
        }
    }

    impl std::error::Error for TestSignerError {}

    impl From<UpdateSupportError> for TestSignerError {
        fn from(error: UpdateSupportError) -> Self {
            Self::Support(error)
        }
    }

    /// Ephemeral ECDSA P-256 key generated inside CNG for one dry run.
    pub struct TestP256Key {
        key: Key,
        public_key_hex: String,
    }

    impl TestP256Key {
        /// Generates a fresh P-256 key pair and exports its public point.
        pub fn generate() -> Result<Self, TestSignerError> {
            // Fail loudly in debug builds if the marker text is ever edited;
            // the marker itself survives release through the `#[used]` static.
            debug_assert_eq!(
                TEST_ONLY_MARKER, "ADPI-TEST-ONLY-P256-SIGNER-NEVER-SHIP",
                "dev-only signer marker"
            );
            let algorithm = Algorithm::open(BCRYPT_ECDSA_P256_ALGORITHM)?;
            let mut handle = null_mut();
            // SAFETY: the provider handle is live and the output handle is
            // written only on success. 256 is a documented P-256 key size.
            let status = unsafe { BCryptGenerateKeyPair(algorithm.0, &mut handle, 256, 0) };
            if status != STATUS_SUCCESS || handle.is_null() {
                return Err(TestSignerError::Cng {
                    operation: "BCryptGenerateKeyPair",
                    status,
                });
            }
            let key = Key(handle);
            // SAFETY: the key handle is live and belongs to the provider.
            let status = unsafe { BCryptFinalizeKeyPair(key.0, 0) };
            if status != STATUS_SUCCESS {
                return Err(TestSignerError::Cng {
                    operation: "BCryptFinalizeKeyPair",
                    status,
                });
            }

            let blob_len = size_of::<BCRYPT_ECCKEY_BLOB>() + P256_PUBLIC_KEY_BYTES - 1;
            let mut blob = vec![0u8; blob_len];
            let mut written = 0u32;
            // SAFETY: the key handle is live, the blob type is the documented
            // ECC public key type and the output buffer is allocated for
            // blob_len bytes.
            let status = unsafe {
                BCryptExportKey(
                    key.0,
                    null_mut(),
                    BCRYPT_ECCPUBLIC_BLOB,
                    blob.as_mut_ptr(),
                    blob.len() as u32,
                    &mut written,
                    0,
                )
            };
            if status != STATUS_SUCCESS {
                return Err(TestSignerError::Cng {
                    operation: "BCryptExportKey",
                    status,
                });
            }
            let written = usize::try_from(written).unwrap_or(usize::MAX);
            if written != blob_len {
                return Err(TestSignerError::UnexpectedLength {
                    value: "exported ECC public blob",
                    length: written,
                    expected: blob_len,
                });
            }
            let point = &blob[size_of::<BCRYPT_ECCKEY_BLOB>()..];
            let mut public_key_hex = String::with_capacity(2 + point.len() * 2);
            public_key_hex.push_str("04");
            for byte in point {
                let _ = write!(public_key_hex, "{byte:02x}");
            }
            Ok(Self {
                key,
                public_key_hex,
            })
        }

        /// Returns the uncompressed SEC1 public point as 130 hex characters.
        #[must_use]
        pub fn public_key_hex(&self) -> &str {
            &self.public_key_hex
        }

        /// Signs message with ECDSA P-256 / SHA-256 and returns raw R || S hex.
        pub fn sign_hex(&self, message: &[u8]) -> Result<String, TestSignerError> {
            let message_len =
                u32::try_from(message.len()).map_err(|_| TestSignerError::MessageTooLong {
                    length: message.len(),
                })?;
            let algorithm = Algorithm::open(BCRYPT_SHA256_ALGORITHM)?;
            let digest = sha256(&algorithm, message, message_len)?;
            let mut signature = [0u8; P256_SIGNATURE_BYTES];
            let mut written = 0u32;
            // SAFETY: the key handle is live, the digest is exactly the 32-byte
            // SHA-256 output, ECDSA takes no padding info and the output buffer
            // is sized for one raw P-256 signature.
            let status = unsafe {
                BCryptSignHash(
                    self.key.0,
                    null(),
                    digest.as_ptr(),
                    digest.len() as u32,
                    signature.as_mut_ptr(),
                    signature.len() as u32,
                    &mut written,
                    0,
                )
            };
            if status != STATUS_SUCCESS {
                return Err(TestSignerError::Cng {
                    operation: "BCryptSignHash",
                    status,
                });
            }
            let written = usize::try_from(written).unwrap_or(usize::MAX);
            if written != P256_SIGNATURE_BYTES {
                return Err(TestSignerError::UnexpectedLength {
                    value: "P-256 signature",
                    length: written,
                    expected: P256_SIGNATURE_BYTES,
                });
            }
            let mut signature_hex = String::with_capacity(P256_SIGNATURE_BYTES * 2);
            for byte in &signature {
                let _ = write!(signature_hex, "{byte:02x}");
            }
            Ok(signature_hex)
        }
    }
}

/// One bounded HTTPS response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsResponse {
    /// HTTP status code returned by the server.
    pub status: u16,
    /// Response body, never larger than MAX_HTTPS_BODY_BYTES.
    pub body: Vec<u8>,
}

/// Performs one HTTPS GET with WinHTTP and follows at most one redirect.
///
/// The URL must be the pinned release index endpoint, a pinned github.com
/// release-download URL or a URL on the deliberate GitHub object host. Any
/// explicit port, userinfo, fragment, backslash, control character, dot
/// segment or encoded separator is refused before a WinHTTP handle is created,
/// so the public transport cannot be pointed at another repository or host.
///
/// WinHTTP automatic redirects, authentication and cookies stay disabled. A
/// 301/302/303/307/308 response is followed exactly once, and only when its
/// Location resolves to the pinned GitHub object host over HTTPS with the same
/// syntactic rules; a second redirect, a missing Location, an HTTP downgrade
/// or a github.com/api.github.com/foreign target fails closed. Each hop uses a
/// fresh session with fixed headers, so no authorization or cookie state can
/// cross hosts. Every blocking WinHTTP phase is capped to the time left before
/// one shared [`HTTPS_TOTAL_DEADLINE`] created here, so resolve, connect, send,
/// response headers, body reads and both hops draw from the same budget. A
/// final non-200 status is returned as data for the caller to reject.
pub fn https_get(url: &str) -> Result<HttpsResponse, UpdateSupportError> {
    https_get_with_bearer(url, None, None)
}

/// Performs one bounded HTTPS GET, optionally with a GitHub bearer token.
///
/// The token is only attached to GitHub requests (api.github.com and the
/// release-download host): redirects to the object host open a fresh session,
/// and a foreign host never receives the header. An empty, non-ASCII or
/// control-character token fails before any handle is created.
pub fn https_get_with_bearer(
    url: &str,
    token: Option<&str>,
    accept: Option<&str>,
) -> Result<HttpsResponse, UpdateSupportError> {
    let token = token.map(validated_token).transpose()?;
    let accept = accept.map(validated_accept).transpose()?;
    let budget = RequestBudget::start(Instant::now());
    let mut target = parse_target(url)?;
    let mut hops_used = 0usize;
    loop {
        let response = request_once(&target, budget, token.as_deref(), accept.as_deref())?;
        let Some(next) = redirect_target(
            &target,
            hops_used,
            response.status,
            response.location.as_deref(),
        )?
        else {
            return Ok(HttpsResponse {
                status: response.status,
                body: response.body,
            });
        };
        hops_used += 1;
        target = next;
    }
}

/// Validates an accept header before any WinHTTP handle exists.
///
/// Only a single media type without parameters is accepted: a caller cannot
/// smuggle a second header through the value.
fn validated_accept(accept: &str) -> Result<String, UpdateSupportError> {
    let accept = accept.trim();
    if accept.is_empty()
        || accept.len() > 128
        || !accept.is_ascii()
        || accept.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(UpdateSupportError::InvalidAcceptHeader);
    }
    Ok(accept.to_owned())
}

/// Validates a bearer token before any WinHTTP handle exists.
///
/// Only the shape is echoed back; the token value never appears in an error.
fn validated_token(token: &str) -> Result<String, UpdateSupportError> {
    let token = token.trim();
    if token.len() < 8
        || token.len() > 1024
        || !token.is_ascii()
        || token.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(UpdateSupportError::InvalidToken);
    }
    Ok(token.to_owned())
}

/// One wall-clock budget shared by every phase and redirect hop of a request.
#[derive(Clone, Copy, Debug)]
struct RequestBudget {
    deadline: Instant,
}

impl RequestBudget {
    /// Starts the single request budget at now.
    fn start(now: Instant) -> Self {
        Self {
            deadline: now + HTTPS_TOTAL_DEADLINE,
        }
    }

    /// Returns the time left, or fails closed once the deadline is reached.
    ///
    /// A zero or negative remainder is an expiration, never an infinite
    /// budget.
    fn remaining(self, now: Instant) -> Result<Duration, UpdateSupportError> {
        self.deadline
            .checked_duration_since(now)
            .filter(|remaining| !remaining.is_zero())
            .ok_or(UpdateSupportError::DeadlineExceeded)
    }

    /// Caps one WinHTTP phase timeout to the remaining budget in milliseconds.
    ///
    /// The result is always positive so a sub-millisecond remainder becomes a
    /// 1 ms timeout instead of WinHTTP's "no timeout" value.
    fn phase_timeout_ms(self, configured_ms: i32, now: Instant) -> Result<i32, UpdateSupportError> {
        let remaining_ms = i32::try_from(self.remaining(now)?.as_millis()).unwrap_or(i32::MAX);
        Ok(configured_ms.min(remaining_ms.max(1)))
    }
}

/// Result of one HTTPS exchange before any redirect decision.
struct RawResponse {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Performs exactly one HTTPS GET for an already validated target.
///
/// Every blocking phase first caps its WinHTTP timeout to the shared budget and
/// the budget is checked again after the call, so a slow phase cannot overrun
/// the request deadline.
fn request_once(
    target: &Target,
    budget: RequestBudget,
    token: Option<&str>,
    accept: Option<&str>,
) -> Result<RawResponse, UpdateSupportError> {
    budget.remaining(Instant::now())?;
    let agent = wide(USER_AGENT);
    // SAFETY: the agent string is NUL-terminated and no proxy arguments are
    // passed; the returned session handle is null on failure and owned below.
    let session = Session(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err(last_winhttp("WinHttpOpen"));
    }
    // Cap resolve and connect to the budget before the name resolution and
    // the TCP/TLS connection start.
    set_session_timeouts(&session, budget)?;

    let host = wide(&target.host);
    // SAFETY: the session handle is live, the host is NUL-terminated and the
    // port is the documented HTTPS default.
    let connect = Connect(unsafe {
        WinHttpConnect(session.0, host.as_ptr(), INTERNET_DEFAULT_HTTPS_PORT, 0)
    });
    if connect.0.is_null() {
        return Err(last_winhttp("WinHttpConnect"));
    }
    budget.remaining(Instant::now())?;

    let verb = wide("GET");
    let object = wide(&target.object);
    // SAFETY: both strings are NUL-terminated wide strings, no referrer or
    // accept types are passed and the flag forces TLS.
    let request = Request(unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            object.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    });
    if request.0.is_null() {
        return Err(last_winhttp("WinHttpOpenRequest"));
    }

    let disabled =
        WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES;
    // SAFETY: the request handle is live and the option value is a live u32
    // of the documented size.
    let applied = unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&disabled as *const u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    if applied == 0 {
        return Err(last_winhttp(
            "WinHttpSetOption(WINHTTP_OPTION_DISABLE_FEATURE)",
        ));
    }
    let redirect_policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    // SAFETY: same as above; the redirect policy is an additional guard next
    // to the disabled redirect feature.
    let applied = unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&redirect_policy as *const u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    if applied == 0 {
        return Err(last_winhttp(
            "WinHttpSetOption(WINHTTP_OPTION_REDIRECT_POLICY)",
        ));
    }

    let accept_header = match accept {
        Some(value) => format!("Accept: {value}\r\n"),
        None => ACCEPT_HEADER.to_owned(),
    };
    let headers = wide(&accept_header);
    // SAFETY: the request handle is live and the header string is
    // NUL-terminated; the explicit length excludes the terminator.
    let added = unsafe {
        WinHttpAddRequestHeaders(
            request.0,
            headers.as_ptr(),
            (headers.len() - 1) as u32,
            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
        )
    };
    if added == 0 {
        return Err(last_winhttp("WinHttpAddRequestHeaders"));
    }

    // A bearer token is only meaningful for GitHub itself: the API host and
    // the release-download host. The object host opened after the redirect
    // carries a signed URL and never receives the header.
    if let Some(token) = token {
        if matches!(target.host.as_str(), "api.github.com" | "github.com") {
            let authorization = wide(&format!("Authorization: Bearer {token}\r\n"));
            // SAFETY: the request handle is live and the header string is
            // NUL-terminated; the explicit length excludes the terminator.
            let added = unsafe {
                WinHttpAddRequestHeaders(
                    request.0,
                    authorization.as_ptr(),
                    (authorization.len() - 1) as u32,
                    WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
                )
            };
            if added == 0 {
                return Err(last_winhttp("WinHttpAddRequestHeaders(Authorization)"));
            }
        }
    }

    // Tighten send and receive to the remaining budget before the request is
    // written and the response headers are awaited.
    set_session_timeouts(&session, budget)?;
    // SAFETY: the request handle is live; this is a body-less GET.
    let sent = unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) };
    if sent == 0 {
        return Err(last_winhttp("WinHttpSendRequest"));
    }
    budget.remaining(Instant::now())?;
    // SAFETY: the request handle is live and no context is needed.
    let received = unsafe { WinHttpReceiveResponse(request.0, null_mut()) };
    if received == 0 {
        return Err(last_winhttp("WinHttpReceiveResponse"));
    }
    budget.remaining(Instant::now())?;

    let status = query_status(&request)?;
    let status = u16::try_from(status).map_err(|_| UpdateSupportError::InvalidStatus { status })?;
    let location = if is_redirect_status(status) {
        query_location(&request)?
    } else {
        None
    };
    let body = read_body(&request, &session, budget)?;
    Ok(RawResponse {
        status,
        location,
        body,
    })
}

/// Applies the shared budget to every WinHTTP phase timeout.
///
/// The configured per-phase values are ceilings: the actual timeout is the
/// smaller of that ceiling and the time left before the request deadline, so a
/// single budget bounds resolve, connect, send and receive across both hops.
fn set_session_timeouts(
    session: &Session,
    budget: RequestBudget,
) -> Result<(), UpdateSupportError> {
    let now = Instant::now();
    let resolve = budget.phase_timeout_ms(RESOLVE_TIMEOUT_MS, now)?;
    let connect = budget.phase_timeout_ms(CONNECT_TIMEOUT_MS, now)?;
    let send = budget.phase_timeout_ms(SEND_TIMEOUT_MS, now)?;
    let receive = budget.phase_timeout_ms(RECEIVE_TIMEOUT_MS, now)?;
    // SAFETY: the session handle is live and all four timeouts are positive
    // and capped to the shared budget.
    let applied = unsafe { WinHttpSetTimeouts(session.0, resolve, connect, send, receive) };
    if applied == 0 {
        return Err(last_winhttp("WinHttpSetTimeouts"));
    }
    Ok(())
}

/// Reads the Location header of a redirect response.
///
/// A missing header is None; an unreadable or oversized header is a fail-closed
/// redirect rejection, never an empty follow-up request.
fn query_location(request: &Request) -> Result<Option<String>, UpdateSupportError> {
    let mut buffer = vec![0u16; MAX_URL_BYTES + 1];
    let mut length = u32::try_from(buffer.len() * size_of::<u16>()).unwrap_or(u32::MAX);
    // SAFETY: the request handle is live and the buffer is a live UTF-16 array
    // whose byte length is passed. The header name is null because
    // WINHTTP_QUERY_LOCATION names the header itself.
    let queried = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_LOCATION,
            null(),
            buffer.as_mut_ptr().cast(),
            &mut length,
            null_mut(),
        )
    };
    if queried == 0 {
        // SAFETY: GetLastError has no preconditions.
        let code = unsafe { GetLastError() };
        if code == ERROR_WINHTTP_HEADER_NOT_FOUND {
            return Ok(None);
        }
        if code == ERROR_INSUFFICIENT_BUFFER {
            return Err(UpdateSupportError::RedirectRejected(
                "redirect Location header is too long".to_owned(),
            ));
        }
        return Err(UpdateSupportError::WinHttp {
            operation: "WinHttpQueryHeaders(WINHTTP_QUERY_LOCATION)",
            code,
        });
    }
    let mut chars = usize::try_from(length).unwrap_or(0) / 2;
    if chars > buffer.len() {
        chars = buffer.len();
    }
    while chars > 0 && buffer[chars - 1] == 0 {
        chars -= 1;
    }
    let text = String::from_utf16(&buffer[..chars]).map_err(|_| {
        UpdateSupportError::RedirectRejected("redirect Location is not valid UTF-16".to_owned())
    })?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(text))
}

/// Decides whether a response is followed by one explicit redirect.
///
/// Pure and bounded: only 301/302/303/307/308 are redirects, at most
/// [`MAX_REDIRECT_HOPS`] (one) hop is allowed, and the Location must resolve to
/// the pinned GitHub object host over HTTPS under the same strict syntactic
/// rules as a request URL. A hop back to github.com or api.github.com is
/// refused because only the object host may serve the redirect target.
fn redirect_target(
    current: &Target,
    hops_used: usize,
    status: u16,
    location: Option<&str>,
) -> Result<Option<Target>, UpdateSupportError> {
    if !is_redirect_status(status) {
        return Ok(None);
    }
    if hops_used >= MAX_REDIRECT_HOPS {
        return Err(UpdateSupportError::RedirectLimitExceeded);
    }
    let location = location.ok_or_else(|| {
        UpdateSupportError::RedirectRejected("redirect response has no Location header".to_owned())
    })?;
    let resolved =
        resolve_location(current, location).map_err(UpdateSupportError::RedirectRejected)?;
    let parts = split_https_url(&resolved).map_err(UpdateSupportError::RedirectRejected)?;
    let Some(object_host) = OBJECT_HOSTS
        .iter()
        .find(|host| parts.host.eq_ignore_ascii_case(host))
    else {
        return Err(UpdateSupportError::RedirectRejected(format!(
            "redirect target host {} is not a pinned GitHub object host",
            parts.host
        )));
    };
    Ok(Some(Target {
        host: (*object_host).to_owned(),
        object: parts.object.to_owned(),
    }))
}

/// Resolves a Location value against the current request URL.
///
/// Absolute HTTPS, protocol-relative, root-relative, query-only and
/// path-relative forms are supported. Relative forms are joined without
/// normalisation: a dot segment therefore survives into the validated URL and
/// is rejected instead of being collapsed into a request outside the pinned
/// path. Any other scheme, including an https downgrade, is refused.
fn resolve_location(current: &Target, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.is_empty() {
        return Err("redirect Location is empty".to_owned());
    }
    if location.len() > MAX_URL_BYTES {
        return Err(format!(
            "redirect Location is longer than {MAX_URL_BYTES} bytes"
        ));
    }
    if location
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'\\')
    {
        return Err("redirect Location contains a control character or backslash".to_owned());
    }
    if location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    if location.starts_with("https:") || location.contains("://") {
        return Err("redirect Location uses a scheme other than https".to_owned());
    }
    if location.starts_with("//") {
        return Ok(format!("https:{location}"));
    }
    let origin = format!("https://{}", current.host);
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    let path = current
        .object
        .split('?')
        .next()
        .unwrap_or(current.object.as_str());
    if location.starts_with('?') {
        return Ok(format!("{origin}{path}{location}"));
    }
    let slash = path.rfind('/').ok_or_else(|| {
        "redirect Location cannot be resolved against the current path".to_owned()
    })?;
    Ok(format!("{origin}{}{location}", &path[..=slash]))
}

fn query_status(request: &Request) -> Result<u32, UpdateSupportError> {
    let mut status: u32 = 0;
    let mut length = size_of::<u32>() as u32;
    // SAFETY: the request handle is live, the query asks for a numeric status
    // code and the output buffer is a live u32 of the declared size.
    let queried = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut length,
            null_mut(),
        )
    };
    if queried == 0 {
        return Err(last_winhttp(
            "WinHttpQueryHeaders(WINHTTP_QUERY_STATUS_CODE)",
        ));
    }
    Ok(status)
}

fn read_body(
    request: &Request,
    session: &Session,
    budget: RequestBudget,
) -> Result<Vec<u8>, UpdateSupportError> {
    let mut body = Vec::new();
    loop {
        // Each data-available/read pair is its own blocking phase: cap the
        // receive timeout to the remaining budget and check it again after.
        set_session_timeouts(session, budget)?;
        budget.remaining(Instant::now())?;
        let mut available: u32 = 0;
        // SAFETY: the request handle is live and the output size is written
        // only on success.
        let queried = unsafe { WinHttpQueryDataAvailable(request.0, &mut available) };
        if queried == 0 {
            return Err(last_winhttp("WinHttpQueryDataAvailable"));
        }
        budget.remaining(Instant::now())?;
        if available == 0 {
            return Ok(body);
        }
        let remaining = MAX_HTTPS_BODY_BYTES - body.len();
        if remaining == 0 {
            return Err(UpdateSupportError::BodyTooLarge {
                limit: MAX_HTTPS_BODY_BYTES,
            });
        }
        let wanted = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(remaining);
        let mut chunk = vec![0u8; wanted];
        set_session_timeouts(session, budget)?;
        budget.remaining(Instant::now())?;
        let mut read: u32 = 0;
        // SAFETY: the request handle is live, the buffer is allocated for
        // exactly wanted bytes and the count is written only on success.
        let loaded = unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                wanted as u32,
                &mut read,
            )
        };
        if loaded == 0 {
            return Err(last_winhttp("WinHttpReadData"));
        }
        budget.remaining(Instant::now())?;
        if read == 0 {
            return Ok(body);
        }
        let count = usize::try_from(read).unwrap_or(0).min(wanted);
        body.extend_from_slice(&chunk[..count]);
    }
}

/// Parsed HTTPS target: pinned host and request object.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    host: String,
    object: String,
}

/// Parsed absolute HTTPS URL: bare host and request object.
struct UrlParts<'a> {
    host: &'a str,
    object: &'a str,
}

/// Splits an HTTPS URL and applies the strict syntactic rules.
///
/// Only HTTPS is accepted, the authority must be a bare DNS name (no userinfo,
/// port or IP literal), a fragment, backslash or control character is refused,
/// the path must be absolute and neither dot segments nor percent-encoded dots
/// or separators are allowed. Host and repository policy is applied by the
/// caller so request URLs and redirect targets can use different host rules.
fn split_https_url(url: &str) -> Result<UrlParts<'_>, String> {
    if url.is_empty() {
        return Err("url is empty".to_owned());
    }
    if url.len() > MAX_URL_BYTES {
        return Err(format!("url is longer than {MAX_URL_BYTES} bytes"));
    }
    if url
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'\\')
    {
        return Err("url contains a control character or backslash".to_owned());
    }
    if url.contains('#') {
        return Err("url fragment is not allowed".to_owned());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "only https is allowed".to_owned())?;
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains(':') {
        return Err("url authority must be a bare host name without userinfo or port".to_owned());
    }
    if authority.starts_with('[') || authority.ends_with(']') {
        return Err("url authority must be a DNS name, not an IP literal".to_owned());
    }
    let object = &rest[authority_end..];
    if !object.starts_with('/') || object.len() == 1 {
        return Err("url has no request path".to_owned());
    }
    let path_only = object.split('?').next().unwrap_or(object);
    if path_only
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("url path must not contain dot segments".to_owned());
    }
    let lowered = path_only.to_ascii_lowercase();
    if ["%2e", "%2f", "%5c"]
        .iter()
        .any(|encoded| lowered.contains(encoded))
    {
        return Err("url path must not contain percent-encoded dots or separators".to_owned());
    }
    Ok(UrlParts {
        host: authority,
        object,
    })
}

/// Parses and validates a release request URL.
///
/// The accepted set is exactly the pinned release index endpoint, an asset
/// below the pinned github.com release-download path and the deliberate GitHub
/// object host. This mirrors
/// adpi-service::update::validate_release_transport_url so a request cannot
/// reach the Windows transport without passing the same policy.
fn parse_target(url: &str) -> Result<Target, UpdateSupportError> {
    let parts = split_https_url(url).map_err(UpdateSupportError::UrlRejected)?;
    let host = parts.host.to_ascii_lowercase();
    if host == RELEASE_INDEX_HOST {
        let asset_path = parts.object.split('?').next().unwrap_or(parts.object);
        if url != LATEST_RELEASE_URL && !is_release_asset_api_path(asset_path) {
            return Err(UpdateSupportError::UrlRejected(format!(
                "{RELEASE_INDEX_HOST} is only allowed for the pinned latest-release endpoint and its release assets"
            )));
        }
    } else if host == GITHUB_HOST {
        if !parts.object.starts_with(GITHUB_RELEASE_DOWNLOAD_PATH) {
            return Err(UpdateSupportError::UrlRejected(
                "path is not the pinned AdaptiveDPI release download path".to_owned(),
            ));
        }
    } else if !OBJECT_HOSTS.iter().any(|allowed| host == *allowed) {
        return Err(UpdateSupportError::UrlRejected(format!(
            "host {host} is not a pinned GitHub release host"
        )));
    }
    Ok(Target {
        host,
        object: parts.object.to_owned(),
    })
}

/// Returns true for `RELEASE_ASSET_API_PATH` followed by a numeric asset id.
fn is_release_asset_api_path(path: &str) -> bool {
    path.strip_prefix(RELEASE_ASSET_API_PATH)
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_winhttp(operation: &'static str) -> UpdateSupportError {
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    UpdateSupportError::WinHttp { operation, code }
}

fn close_winhttp_handle(handle: *mut c_void) {
    if !handle.is_null() {
        // SAFETY: the non-null handle came from WinHTTP and is closed once.
        unsafe {
            WinHttpCloseHandle(handle);
        }
    }
}

/// RAII owner of a WinHTTP session handle.
struct Session(*mut c_void);

impl Drop for Session {
    fn drop(&mut self) {
        close_winhttp_handle(self.0);
    }
}

/// RAII owner of a WinHTTP connect handle.
struct Connect(*mut c_void);

impl Drop for Connect {
    fn drop(&mut self) {
        close_winhttp_handle(self.0);
    }
}

/// RAII owner of a WinHTTP request handle.
struct Request(*mut c_void);

impl Drop for Request {
    fn drop(&mut self) {
        close_winhttp_handle(self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const API_URL: &str = "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest";
    const GITHUB_URL: &str =
        "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/release.json";
    const OBJECT_URL: &str = "https://objects.githubusercontent.com/github-production-release-asset/1/a?X-Amz-Signature=abc";

    fn rejected(result: Result<Target, UpdateSupportError>) -> String {
        match result {
            Err(UpdateSupportError::UrlRejected(reason)) => reason,
            other => panic!("expected UrlRejected, got {other:?}"),
        }
    }

    #[test]
    fn one_budget_covers_all_phases_and_redirect_hops() {
        let start = Instant::now();
        let budget = RequestBudget::start(start);
        assert_eq!(budget.remaining(start).unwrap(), HTTPS_TOTAL_DEADLINE);
        assert_eq!(
            budget.remaining(start + Duration::from_secs(100)),
            Ok(Duration::from_secs(20))
        );
        // The redirect hop reuses the same budget instead of restarting it.
        assert_eq!(
            budget.remaining(start + Duration::from_secs(119)),
            Ok(Duration::from_secs(1)),
            "a hop must not reset the shared deadline"
        );
    }

    #[test]
    fn expired_budget_fails_closed() {
        let start = Instant::now();
        let budget = RequestBudget::start(start);
        assert!(matches!(
            budget.remaining(start + HTTPS_TOTAL_DEADLINE),
            Err(UpdateSupportError::DeadlineExceeded)
        ));
        assert!(matches!(
            budget.remaining(start + HTTPS_TOTAL_DEADLINE + Duration::from_millis(1)),
            Err(UpdateSupportError::DeadlineExceeded)
        ));
        assert!(matches!(
            budget.phase_timeout_ms(
                SEND_TIMEOUT_MS,
                start + HTTPS_TOTAL_DEADLINE + Duration::from_millis(1)
            ),
            Err(UpdateSupportError::DeadlineExceeded)
        ));
    }

    #[test]
    fn phase_timeout_is_capped_to_the_remaining_budget() {
        let start = Instant::now();
        let budget = RequestBudget::start(start);
        assert_eq!(
            budget.phase_timeout_ms(SEND_TIMEOUT_MS, start).unwrap(),
            SEND_TIMEOUT_MS
        );
        assert_eq!(
            budget
                .phase_timeout_ms(
                    SEND_TIMEOUT_MS,
                    start + HTTPS_TOTAL_DEADLINE - Duration::from_secs(5)
                )
                .unwrap(),
            5_000
        );
        assert_eq!(
            budget
                .phase_timeout_ms(
                    RECEIVE_TIMEOUT_MS,
                    start + HTTPS_TOTAL_DEADLINE - Duration::from_secs(1)
                )
                .unwrap(),
            1_000
        );
        // A sub-millisecond budget still produces a positive timeout.
        assert_eq!(
            budget
                .phase_timeout_ms(
                    SEND_TIMEOUT_MS,
                    start + HTTPS_TOTAL_DEADLINE - Duration::from_micros(500)
                )
                .unwrap(),
            1
        );
    }

    fn github_target() -> Target {
        parse_target(GITHUB_URL).unwrap()
    }

    fn object_target() -> Target {
        Target {
            host: OBJECT_HOSTS[0].to_owned(),
            object: "/github-production-release-asset/1/a?X-Amz-Signature=abc".to_owned(),
        }
    }

    #[test]
    fn redirect_statuses_to_the_object_host_are_followed_once() {
        for status in [301u16, 302, 303, 307, 308] {
            let next = redirect_target(&github_target(), 0, status, Some(OBJECT_URL))
                .unwrap()
                .expect("redirect must be followed");
            assert_eq!(next.host, OBJECT_HOSTS[0]);
            assert_eq!(
                next.object,
                "/github-production-release-asset/1/a?X-Amz-Signature=abc"
            );
        }
    }

    #[test]
    fn relative_location_resolves_against_the_current_origin() {
        let current = object_target();
        let next = redirect_target(&current, 0, 302, Some("/other/asset?x=1"))
            .unwrap()
            .expect("root-relative redirect");
        assert_eq!(next.host, OBJECT_HOSTS[0]);
        assert_eq!(next.object, "/other/asset?x=1");

        let next = redirect_target(&current, 0, 302, Some("59f8d1"))
            .unwrap()
            .expect("relative redirect");
        assert_eq!(next.host, OBJECT_HOSTS[0]);
        assert_eq!(next.object, "/github-production-release-asset/1/59f8d1");
    }

    #[test]
    fn non_redirect_statuses_have_no_follow_up() {
        for status in [200u16, 204, 304, 400, 404, 500] {
            assert!(
                redirect_target(&github_target(), 0, status, Some(OBJECT_URL))
                    .unwrap()
                    .is_none(),
                "status {status} must not be followed"
            );
        }
    }

    #[test]
    fn a_second_redirect_is_refused() {
        assert!(matches!(
            redirect_target(&github_target(), 1, 302, Some(OBJECT_URL)),
            Err(UpdateSupportError::RedirectLimitExceeded)
        ));
    }

    #[test]
    fn redirects_to_api_github_or_foreign_hosts_are_refused() {
        for location in [
            API_URL,
            GITHUB_URL,
            "https://evil.example/x",
            "https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/x",
            "https://objects.githubusercontent.com.evil.example/x",
        ] {
            match redirect_target(&github_target(), 0, 302, Some(location)) {
                Err(UpdateSupportError::RedirectRejected(_)) => {}
                other => panic!("expected RedirectRejected for {location}, got {other:?}"),
            }
        }
    }

    #[test]
    fn redirect_downgrade_and_authority_tricks_are_refused() {
        for location in [
            "http://objects.githubusercontent.com/x",
            "https://objects.githubusercontent.com:443/x",
            "https://user@objects.githubusercontent.com/x",
            "//evil.example/x",
            "https://objects.githubusercontent.com/a/../b",
            "https://objects.githubusercontent.com/a/%2e%2e/b",
            "https://objects.githubusercontent.com/a/%2fb",
            "https://objects.githubusercontent.com/a%5cb",
            "https://objects.githubusercontent.com/x#fragment",
            "https://objects.githubusercontent.com/a\\b",
            "ftp://objects.githubusercontent.com/x",
        ] {
            match redirect_target(&github_target(), 0, 302, Some(location)) {
                Err(UpdateSupportError::RedirectRejected(_)) => {}
                other => panic!("expected RedirectRejected for {location}, got {other:?}"),
            }
        }
    }

    #[test]
    fn missing_or_empty_location_is_refused() {
        for location in [None, Some(""), Some("   ")] {
            assert!(
                matches!(
                    redirect_target(&github_target(), 0, 302, location),
                    Err(UpdateSupportError::RedirectRejected(_))
                ),
                "location {location:?} must be refused"
            );
        }
    }

    #[test]
    fn oversized_location_is_refused() {
        let long = format!(
            "https://objects.githubusercontent.com/{}",
            "a".repeat(MAX_URL_BYTES)
        );
        assert!(matches!(
            redirect_target(&github_target(), 0, 302, Some(&long)),
            Err(UpdateSupportError::RedirectRejected(_))
        ));
    }

    #[test]
    fn parser_accepts_pinned_release_urls() {
        let api = parse_target(API_URL).unwrap();
        assert_eq!(api.host, "api.github.com");
        let github = parse_target(GITHUB_URL).unwrap();
        assert_eq!(github.host, "github.com");
        let object = parse_target(OBJECT_URL).unwrap();
        assert_eq!(object.host, "objects.githubusercontent.com");
        assert_eq!(
            object.object,
            "/github-production-release-asset/1/a?X-Amz-Signature=abc"
        );
    }

    #[test]
    fn parser_rejects_paths_outside_the_pinned_repository() {
        for url in [
            "https://api.github.com/repos/evil/AdaptiveDPI/releases/latest",
            "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/1",
            "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/latest?x=1",
            "https://github.com/evil/AdaptiveDPI/releases/download/v0.2.0/x",
            "https://github.com/RomaFka28/AdaptiveDPI/releases/latest",
            "https://github.com/RomaFka28/AdaptiveDPI/archive/v0.2.0.zip",
            "https://raw.githubusercontent.com/RomaFka28/AdaptiveDPI/main/x",
            "https://objects.githubusercontent.com.evil.example/x",
        ] {
            assert!(
                !rejected(parse_target(url)).is_empty(),
                "expected {url} to be refused"
            );
        }
    }

    #[test]
    fn parser_rejects_traversal_and_encoded_separators() {
        for url in [
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/../x",
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/./v0.2.0/x",
            "https://objects.githubusercontent.com/a/%2e%2e/b",
            "https://objects.githubusercontent.com/a/%2E/b",
            "https://objects.githubusercontent.com/a%2fb",
            "https://objects.githubusercontent.com/a%5cb",
        ] {
            let reason = rejected(parse_target(url));
            assert!(!reason.is_empty(), "expected {url} to be refused");
        }
    }

    #[test]
    fn parser_rejects_non_https_and_authority_tricks() {
        for url in [
            "http://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
            "https://github.com:443/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
            "https://user@github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x",
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/x#f",
            "https://github.com/RomaFka28/AdaptiveDPI/releases/download/v0.2.0/a\\b",
            "",
        ] {
            assert!(
                !rejected(parse_target(url)).is_empty(),
                "expected {url} to be refused"
            );
        }
    }

    #[test]
    fn bearer_token_shape_is_validated_without_echoing_it() {
        assert_eq!(
            validated_token("  ghp_0123456789  ").unwrap(),
            "ghp_0123456789"
        );
        for token in ["", "   ", "short", "has\r\nnewline", "РєР»СЋС‡108990"] {
            assert!(
                matches!(
                    validated_token(token),
                    Err(UpdateSupportError::InvalidToken)
                ),
                "expected {token:?} to be refused"
            );
        }
        let long = "a".repeat(1025);
        assert!(matches!(
            validated_token(&long),
            Err(UpdateSupportError::InvalidToken)
        ));
        let error = validated_token("secret\u{1}value").unwrap_err().to_string();
        assert!(!error.contains("secret"));
    }

    #[test]
    fn release_asset_api_route_is_pinned_to_the_product_repository() {
        assert!(parse_target(
            "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/841140850"
        )
        .is_ok());
        for url in [
            "https://api.github.com/repos/evil/AdaptiveDPI/releases/assets/841140850",
            "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/abc",
            "https://api.github.com/repos/RomaFka28/AdaptiveDPI/releases/assets/",
        ] {
            assert!(parse_target(url).is_err(), "expected {url} to be refused");
        }
        assert!(parse_target(
            "https://release-assets.githubusercontent.com/github-production-release-asset/1/a"
        )
        .is_ok());
    }

    #[test]
    fn accept_header_shape_is_validated() {
        assert_eq!(
            validated_accept(" application/octet-stream ").unwrap(),
            "application/octet-stream"
        );
        for header in ["", "   ", "a\r\nb", "ключ123456"] {
            assert!(
                matches!(
                    validated_accept(header),
                    Err(UpdateSupportError::InvalidAcceptHeader)
                ),
                "expected {header:?} to be refused"
            );
        }
    }

    #[test]
    fn dropping_null_winhttp_handles_does_not_call_close_handle() {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError};
        const SENTINEL: u32 = 0x1234_5678;

        // SAFETY: SetLastError / GetLastError only access thread-local state.
        unsafe { SetLastError(SENTINEL) };
        drop(Session(null_mut()));
        assert_eq!(unsafe { GetLastError() }, SENTINEL);

        unsafe { SetLastError(SENTINEL) };
        drop(Connect(null_mut()));
        assert_eq!(unsafe { GetLastError() }, SENTINEL);

        unsafe { SetLastError(SENTINEL) };
        drop(Request(null_mut()));
        assert_eq!(unsafe { GetLastError() }, SENTINEL);
    }
}
