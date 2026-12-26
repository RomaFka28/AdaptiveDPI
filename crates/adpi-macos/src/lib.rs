//! Offline macOS profile, capability-gated policy, metrics, adaptive engine,
//! and update verifier.
pub mod adaptive;
pub mod error;
pub mod metrics;
pub mod pac;
pub mod profile;
pub mod tls_split;
pub mod update;
/// Local profile names.
pub mod config {
    /// Platform settings, independent from Windows service.toml.
    pub const MACOS_PROFILE_FILE: &str = "macos.toml";
}
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod bridge;
#[cfg(target_os = "macos")]
pub mod files;
pub mod policy;
