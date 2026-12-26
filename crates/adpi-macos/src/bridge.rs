//! Private C ABI v1. The caller owns a single handle and lends buffers for one call.
//! See CAdaptive/include/Adaptive.h for the complete caller contract.
use crate::{
    adaptive::FlowOutcome,
    pac::generate_pac_script,
    policy::{FlowLease, SlotMetrics, Store},
    profile::{capabilities_report, BackendMode, MacProfile},
    tls_split::{split_tls_record, TlsRecordSplitMode},
    update::{verify_manifest, ReleaseManifest, UpdateExpectations},
};
use adpi_config::schema::MAX_CONFIG_FILE_BYTES;
use std::{
    ffi::CString, os::raw::c_char, panic::catch_unwind, ptr, slice, str, sync::OnceLock,
    time::Instant,
};

fn monotonic_now() -> std::time::Duration {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

fn alloc_cstring(json: String) -> *mut c_char {
    CString::new(json).map_or(ptr::null_mut(), CString::into_raw)
}

fn defaults() -> Option<String> {
    MacProfile::default_local().to_toml().ok()
}

#[no_mangle]
pub extern "C" fn adpi_v1_create() -> *mut Store {
    catch_unwind(|| {
        let store = Store::new(&defaults()?, "version=1").ok()?;
        Some(Box::into_raw(Box::new(store)))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_destroy(handle: *mut Store) {
    if !handle.is_null() {
        // SAFETY: exclusive ownership is returned once by Swift deinit.
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(handle) }));
    }
}

unsafe fn input<'a>(data: *const u8, len: usize, max: usize) -> Option<&'a str> {
    if data.is_null() || len == 0 || len > max {
        return None;
    }
    // SAFETY: caller lends len initialized bytes for the duration of this call.
    str::from_utf8(unsafe { slice::from_raw_parts(data, len) }).ok()
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_reload(
    handle: *const Store,
    base: *const u8,
    n: usize,
    user: *const u8,
    m: usize,
) -> i32 {
    catch_unwind(|| {
        let max = MAX_CONFIG_FILE_BYTES as usize;
        // SAFETY: the live handle and both borrowed buffers obey Adaptive.h.
        let store = unsafe { handle.as_ref() }?;
        let base = unsafe { input(base, n, max) }?;
        let user = if user.is_null() && m == 0 {
            None
        } else {
            Some(unsafe { input(user, m, max) }?)
        };
        store.reload_with_user(&defaults()?, base, user).ok()
    })
    .ok()
    .flatten()
    .map_or(-1, |()| 0)
}

#[repr(C)]
pub struct Decision {
    generation: u64,
    reason: i32,
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_reason(handle: *const Store, host: *const u8, n: usize) -> i32 {
    // SAFETY: same handle and buffer contract as the extended entry point.
    unsafe { adpi_v1_evaluate(handle, host, n) }.reason
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_evaluate(
    handle: *const Store,
    host: *const u8,
    n: usize,
) -> Decision {
    catch_unwind(|| {
        // SAFETY: caller keeps handle and host alive until return.
        let snapshot = unsafe { handle.as_ref() }?.snapshot().ok()?;
        let host = unsafe { input(host, n, 254) }?;
        Some(Decision {
            generation: snapshot.generation,
            reason: match snapshot.policy.reason(host) {
                "direct" => 0,
                "unmatched" => 1,
                "excluded" => 2,
                "unsupported" => 3,
                "invalid" => 4,
                _ => return None,
            },
        })
    })
    .ok()
    .flatten()
    .unwrap_or(Decision {
        generation: 0,
        reason: -1,
    })
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_active_flows(handle: *const Store) -> usize {
    // SAFETY: the owner lends its live store for this call, as for admission.
    unsafe { handle.as_ref() }.map_or(usize::MAX, Store::active_flows)
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_slot_metrics(handle: *const Store) -> SlotMetrics {
    // SAFETY: Swift borrows its store for this atomic read, just as for active_flows.
    unsafe { handle.as_ref() }.map_or_else(
        || SlotMetrics {
            active: u64::MAX,
            ..SlotMetrics::default()
        },
        Store::slot_metrics,
    )
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_reserve_fixture(handle: *const Store) -> *mut FlowLease {
    catch_unwind(|| {
        // SAFETY: Swift borrows a live store until return.
        let lease = unsafe { handle.as_ref() }?.try_reserve().ok()??;
        if lease.snapshot().policy.reason("127.0.0.1") != "direct" {
            return None;
        }
        Some(Box::into_raw(Box::new(lease)))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_lease_generation(lease: *const FlowLease) -> u64 {
    // SAFETY: Swift retains the lease during this read.
    unsafe { lease.as_ref() }.map_or(0, |l| l.snapshot().generation)
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_lease_timeouts(lease: *const FlowLease) -> Timeouts {
    // SAFETY: Swift borrows the same pinned snapshot as lease_generation.
    unsafe { lease.as_ref() }.map_or_else(Timeouts::default, |lease| {
        let limits = &lease.snapshot().profile.limits;
        Timeouts {
            connect_ms: limits.connect_timeout_ms,
            idle_ms: limits.io_timeout_ms,
        }
    })
}

#[repr(C)]
#[derive(Default)]
pub struct Timeouts {
    pub connect_ms: u64,
    pub idle_ms: u64,
}

#[no_mangle]
pub unsafe extern "C" fn adpi_v1_release(lease: *mut FlowLease) {
    if !lease.is_null() {
        // SAFETY: sole owner returns the allocated slot exactly once.
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(lease) }));
    }
}

/// Free a UTF-8 JSON string returned by `adpi_v1_*_json` functions.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: pointer was created by `CString::into_raw` and freed once.
        let _ = catch_unwind(|| drop(unsafe { CString::from_raw(ptr) }));
    }
}

/// Return a redaction-safe JSON snapshot of store metrics.
/// Caller must release non-null return value via `adpi_v1_free_string`.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_metrics_json(handle: *const Store) -> *mut c_char {
    catch_unwind(|| {
        // SAFETY: caller borrows a live store for this call.
        let store = unsafe { handle.as_ref() }?;
        let json = serde_json::to_string(&store.metrics_snapshot()).ok()?;
        Some(alloc_cstring(json))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// Return a JSON report of backend capabilities and unsupported strategies.
/// Caller must release non-null return value via `adpi_v1_free_string`.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_capabilities_json(mode_code: i32) -> *mut c_char {
    catch_unwind(|| {
        let mode = match mode_code {
            0 => BackendMode::LocalConnectProxy,
            1 => BackendMode::TransparentProxy,
            _ => return None,
        };
        let json = serde_json::to_string(&capabilities_report(mode)).ok()?;
        Some(alloc_cstring(json))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// Record one passive flow outcome in metrics and the adaptive breaker.
/// Returns 0 on success, 1 if the breaker opened, or -1 on error.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_record_outcome(
    handle: *const Store,
    strategy: *const u8,
    strategy_len: usize,
    outcome_code: i32,
) -> i32 {
    catch_unwind(|| {
        // SAFETY: caller keeps handle and strategy slice alive for this call.
        let store = unsafe { handle.as_ref() }?;
        let strategy = unsafe { input(strategy, strategy_len, 128) }?;
        let outcome = FlowOutcome::from_code(outcome_code)?;
        let opened = store
            .record_outcome(strategy, outcome, monotonic_now())
            .ok()?;
        Some(i32::from(opened))
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

fn strategy_to_code(strategy: &str) -> i32 {
    match strategy {
        "direct" => 0,
        "macos_tlsrec_midsld" => 1,
        "macos_tlsrec_sniext" => 2,
        "macos_clienthello_split" => 3,
        _ => 0,
    }
}

fn strategy_from_code(code: i32) -> Option<&'static str> {
    match code {
        0 => Some("direct"),
        1 => Some("macos_tlsrec_midsld"),
        2 => Some("macos_tlsrec_sniext"),
        3 => Some("macos_clienthello_split"),
        _ => None,
    }
}

/// Select the active Tier 0 strategy for `host` using policy and per-domain breakers.
/// Returns: 0 = direct, 1 = macos_tlsrec_midsld, 2 = macos_tlsrec_sniext,
/// 3 = macos_clienthello_split, -1 = error.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_select_strategy(
    handle: *const Store,
    host: *const u8,
    host_len: usize,
) -> i32 {
    catch_unwind(|| {
        // SAFETY: caller keeps handle and host slice alive for this call.
        let store = unsafe { handle.as_ref() }?;
        let host = unsafe { input(host, host_len, 254) }?;
        let strategy = store.select_strategy_for_host(host, monotonic_now());
        Some(strategy_to_code(strategy))
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

/// Record one passive per-domain flow outcome in metrics and the per-domain breaker.
/// `strategy_code`: 0 = direct, 1 = macos_tlsrec_midsld, 2 = macos_tlsrec_sniext,
/// 3 = macos_clienthello_split.
/// Returns 0 on success, 1 if the breaker opened, or -1 on error.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_record_domain_outcome(
    handle: *const Store,
    host: *const u8,
    host_len: usize,
    strategy_code: i32,
    outcome_code: i32,
) -> i32 {
    catch_unwind(|| {
        // SAFETY: caller keeps handle and host slice alive for this call.
        let store = unsafe { handle.as_ref() }?;
        let host = unsafe { input(host, host_len, 254) }?;
        let strategy = strategy_from_code(strategy_code)?;
        let outcome = FlowOutcome::from_code(outcome_code)?;
        let opened = store
            .record_domain_outcome(host, strategy, outcome, monotonic_now())
            .ok()?;
        Some(i32::from(opened))
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

/// Record aggregate bytes forwarded for a flow direction.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_record_bytes(
    handle: *const Store,
    upstream: u64,
    downstream: u64,
) {
    let _ = catch_unwind(|| {
        // SAFETY: caller borrows a live store for this call.
        if let Some(store) = unsafe { handle.as_ref() } {
            store.record_bytes(upstream, downstream);
        }
    });
}

/// Verify an update manifest JSON against local expectations (fail-closed).
/// Caller must release non-null return value via `adpi_v1_free_string`.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_verify_update_json(
    manifest_json: *const u8,
    manifest_len: usize,
    current_version: *const u8,
    current_version_len: usize,
    expected_team_id: *const u8,
    expected_team_id_len: usize,
    expected_bundle_id: *const u8,
    expected_bundle_id_len: usize,
    expected_ipc_version: u32,
    actual_sha256: *const u8,
    actual_sha256_len: usize,
) -> *mut c_char {
    catch_unwind(|| {
        // SAFETY: all slices are borrowed initialized UTF-8 buffers for this call.
        let raw = unsafe { input(manifest_json, manifest_len, 65_536) }?;
        let current = unsafe { input(current_version, current_version_len, 64) }?;
        let team_id = unsafe { input(expected_team_id, expected_team_id_len, 64) }?;
        let bundle_id = unsafe { input(expected_bundle_id, expected_bundle_id_len, 256) }?;
        let sha = unsafe { input(actual_sha256, actual_sha256_len, 64) }?;
        let manifest: ReleaseManifest = serde_json::from_str(raw).ok()?;
        let result = verify_manifest(
            &manifest,
            &UpdateExpectations {
                current_version: current,
                expected_team_id: team_id,
                expected_bundle_id: bundle_id,
                expected_ipc_version,
                actual_payload_sha256: sha,
            },
        );
        let json = serde_json::to_string(&result).ok()?;
        Some(alloc_cstring(json))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// Split a single TLS `ClientHello` record into two valid TLS records.
/// `mode_code`: 1 = midsld, 2 = sniext.
/// Returns new byte length (`>0`), `0` for fail-open passthrough, or `-1` on error.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_transform_client_hello(
    mode_code: i32,
    input_ptr: *const u8,
    input_len: usize,
    out_ptr: *mut u8,
    out_cap: usize,
) -> isize {
    catch_unwind(|| {
        let mode = TlsRecordSplitMode::from_code(mode_code)?;
        if input_ptr.is_null() || input_len == 0 || input_len > 5 + 16_384 || out_ptr.is_null() {
            return None;
        }
        // SAFETY: caller lends initialized input and writable output buffer for this call.
        let src = unsafe { slice::from_raw_parts(input_ptr, input_len) };
        let Some(transformed) = split_tls_record(src, mode) else {
            return Some(0);
        };
        if transformed.len() > out_cap {
            return None;
        }
        // SAFETY: destination buffer capacity verified above.
        unsafe { ptr::copy_nonoverlapping(transformed.as_ptr(), out_ptr, transformed.len()) };
        isize::try_from(transformed.len()).ok()
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

/// Generate a safe PAC script from `domains.toml` and optional `domains.user.toml`.
/// Caller must release non-null return value via `adpi_v1_free_string`.
#[no_mangle]
pub unsafe extern "C" fn adpi_v1_generate_pac(
    base: *const u8,
    base_len: usize,
    user: *const u8,
    user_len: usize,
    proxy_port: u16,
) -> *mut c_char {
    catch_unwind(|| {
        let max = MAX_CONFIG_FILE_BYTES as usize;
        // SAFETY: borrowed UTF-8 slices obey Adaptive.h contract.
        let base_str = unsafe { input(base, base_len, max) }?;
        let user_str = if user.is_null() && user_len == 0 {
            None
        } else {
            Some(unsafe { input(user, user_len, max) }?)
        };
        let script = generate_pac_script(base_str, user_str, proxy_port).ok()?;
        Some(alloc_cstring(script))
    })
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lease_retains_timeouts_across_reload_and_store_shutdown() {
        let rules = r#"version=1
[[rules]]
pattern="127.0.0.1/32"
action="allow"
strategy_candidates=["direct"]"#;
        let mut profile = MacProfile::default_local();
        profile.limits.connect_timeout_ms = 900;
        profile.limits.io_timeout_ms = 1500;
        let store = Store::new(&profile.to_toml().unwrap(), rules).unwrap();
        // SAFETY: the store lives through admission. Both leases are released exactly once.
        unsafe {
            let first = adpi_v1_reserve_fixture(&store);
            assert!(!first.is_null());
            assert_eq!(adpi_v1_active_flows(&store), 1);
            store.reload(&defaults().unwrap(), rules).unwrap();
            let second = adpi_v1_reserve_fixture(&store);
            assert!(!second.is_null());
            assert_eq!(adpi_v1_active_flows(&store), 2);
            drop(store);
            let old = adpi_v1_lease_timeouts(first);
            let new = adpi_v1_lease_timeouts(second);
            assert_eq!((old.connect_ms, old.idle_ms), (900, 1500));
            assert_eq!((new.connect_ms, new.idle_ms), (3000, 30000));
            assert_eq!(adpi_v1_lease_timeouts(ptr::null()).connect_ms, 0);
            adpi_v1_release(first);
            adpi_v1_release(second);
        }
    }

    #[test]
    fn rejects_invalid_buffers() {
        let h = adpi_v1_create();
        assert!(!h.is_null());
        let bad = [255u8];
        // SAFETY: all non-null buffers have the stated length and h is freed once.
        unsafe {
            assert_eq!(adpi_v1_active_flows(ptr::null()), usize::MAX);
            assert_eq!(adpi_v1_slot_metrics(ptr::null()).active, u64::MAX);
            assert_eq!(adpi_v1_slot_metrics(h), SlotMetrics::default());
            assert_eq!(adpi_v1_reason(ptr::null(), bad.as_ptr(), 1), -1);
            assert_eq!(adpi_v1_reason(h, ptr::null(), 1), -1);
            assert_eq!(adpi_v1_reason(h, bad.as_ptr(), 1), -1);
            assert_eq!(
                adpi_v1_reload(h, b"version=1".as_ptr(), 9, ptr::null(), 1),
                -1
            );
            adpi_v1_destroy(h);
        }
    }
}
