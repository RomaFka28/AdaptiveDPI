#pragma once
#include <stdint.h>
#include <stddef.h>

// Sole owner must destroy once after all calls return. No concurrent destruction.
// Inputs are borrowed initialized bytes, immutable until return. No retained buffers.
// The handle supports concurrent reads and atomic reloads. NULL create = failure.
typedef struct AdpiStore AdpiStore;
AdpiStore *adpi_v1_create(void);
void adpi_v1_destroy(AdpiStore *store);
// Documents: UTF-8, 1..2097152 bytes each. Only (NULL,0) omits user.
// 0 success, -1 rejected.
int32_t adpi_v1_reload(const AdpiStore *, const uint8_t *, size_t, const uint8_t *, size_t);
// UTF-8 host 1..254 bytes. -1 error, 0 direct, 1 unmatched, 2 excluded,
// 3 unsupported, 4 invalid. No decision enables packet transformation.
int32_t adpi_v1_reason(const AdpiStore *, const uint8_t *, size_t);
// Both fields come from one snapshot. Generation starts at 1 per store.
// On error generation is 0 and reason is -1. Same input contract as adpi_v1_reason.
typedef struct { uint64_t generation; int32_t reason; } AdpiDecision;
AdpiDecision adpi_v1_evaluate(const AdpiStore *, const uint8_t *, size_t);

// One owned slot for the fixed 127.0.0.1 fixture. NULL on refusal or error.
// Pinned independently of store lifetime. Release once after its last use.
typedef struct AdpiLease AdpiLease;
// Instantaneous count across generations. SIZE_MAX for a null store.
size_t adpi_v1_active_flows(const AdpiStore *);
// Cumulative physical slot counters for this store. Sample after draining for
// exact totals. Fields may advance independently. UINT64_MAX active for NULL.
typedef struct { uint64_t active, peak, acquired, released, full; } AdpiSlotMetrics;
AdpiSlotMetrics adpi_v1_slot_metrics(const AdpiStore *);
AdpiLease *adpi_v1_reserve_fixture(const AdpiStore *);
uint64_t adpi_v1_lease_generation(const AdpiLease *);
// Milliseconds from the pinned profile. Both are zero for a NULL lease.
typedef struct { uint64_t connect_ms; uint64_t idle_ms; } AdpiTimeouts;
AdpiTimeouts adpi_v1_lease_timeouts(const AdpiLease *);
void adpi_v1_release(AdpiLease *);

// Extended v1 ABI (redaction-safe JSON metrics, capabilities, outcomes, updates).
// Caller must free every non-NULL char * returned by *_json via adpi_v1_free_string.
void adpi_v1_free_string(char *);
char *adpi_v1_metrics_json(const AdpiStore *);
// mode_code: 0 = local_connect_proxy, 1 = transparent_proxy.
char *adpi_v1_capabilities_json(int32_t mode_code);
// outcome_code: 0 success, 1 service_failure, 2 dns_failure, 3 transport_failure,
// 4 cancelled, 5 path_changed, 6 indeterminate.
// Returns 0 success, 1 breaker opened, -1 error.
int32_t adpi_v1_record_outcome(const AdpiStore *, const uint8_t *strategy, size_t strategy_len, int32_t outcome_code);
void adpi_v1_record_bytes(const AdpiStore *, uint64_t upstream, uint64_t downstream);
// Verifies update manifest JSON against local expectations (fail-closed).
char *adpi_v1_verify_update_json(
    const uint8_t *manifest_json, size_t manifest_len,
    const uint8_t *current_version, size_t current_version_len,
    const uint8_t *expected_team_id, size_t expected_team_id_len,
    const uint8_t *expected_bundle_id, size_t expected_bundle_id_len,
    uint32_t expected_ipc_version,
    const uint8_t *actual_sha256, size_t actual_sha256_len);

// Tier 0 flow helpers (no root, no TLS MITM).
// mode_code: 1 = macos_tlsrec_midsld, 2 = macos_tlsrec_sniext.
// Returns >0 transformed byte length, 0 passthrough (non-TLS/no-SNI), -1 error.
ptrdiff_t adpi_v1_transform_client_hello(
    int32_t mode_code,
    const uint8_t *input, size_t input_len,
    uint8_t *out, size_t out_cap);
// Caller must free non-NULL result via adpi_v1_free_string.
char *adpi_v1_generate_pac(
    const uint8_t *base, size_t base_len,
    const uint8_t *user, size_t user_len,
    uint16_t proxy_port);
// Per-domain adaptive Tier 0 strategy selection and passive failover.
// Returns: 0 = direct, 1 = macos_tlsrec_midsld, 2 = macos_tlsrec_sniext,
// 3 = macos_clienthello_split, -1 = error.
int32_t adpi_v1_select_strategy(const AdpiStore *, const uint8_t *host, size_t host_len);
// strategy_code: 0 = direct, 1 = macos_tlsrec_midsld, 2 = macos_tlsrec_sniext,
// 3 = macos_clienthello_split. outcome_code matches adpi_v1_record_outcome.
// Returns 0 ok, 1 breaker opened, -1 error.
int32_t adpi_v1_record_domain_outcome(
    const AdpiStore *,
    const uint8_t *host, size_t host_len,
    int32_t strategy_code, int32_t outcome_code);
