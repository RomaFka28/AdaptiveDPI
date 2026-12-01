//! Policy snapshot types shared by the portable service and Windows adapter.

/// Version and skipped rules of the active runtime policy, read together.
///
/// Kept in an unconditionally compiled module so portable crates can name the
/// type without depending on the Windows-only production composition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Config-store version the policy was built from, when known.
    pub version: Option<u64>,
    /// Rules the active policy cannot represent and leaves direct.
    pub skipped_rules: Vec<String>,
}
