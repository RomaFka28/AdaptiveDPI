import CAdaptive
import Foundation

/// Explicit Tier 0 macOS socket/flow strategies (zero root, zero TLS MITM).
public enum MacFlowStrategy: String, Codable, Sendable, CaseIterable, Identifiable {
    case direct
    case tlsRecMidSLD = "macos_tlsrec_midsld"
    case tlsRecSNIExt = "macos_tlsrec_sniext"
    case clientHelloSplit = "macos_clienthello_split"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .direct: "Direct (без изменений)"
        case .tlsRecMidSLD: "TLSRec MidSLD (рекомендуется)"
        case .tlsRecSNIExt: "TLSRec SNIExt"
        case .clientHelloSplit: "ClientHello Split (TCP_NODELAY)"
        }
    }

    var cModeCode: Int32? {
        switch self {
        case .tlsRecMidSLD: 1
        case .tlsRecSNIExt: 2
        case .direct, .clientHelloSplit: nil
        }
    }

    public var cStrategyCode: Int32 {
        switch self {
        case .direct: 0
        case .tlsRecMidSLD: 1
        case .tlsRecSNIExt: 2
        case .clientHelloSplit: 3
        }
    }

    public init?(cStrategyCode: Int32) {
        switch cStrategyCode {
        case 0: self = .direct
        case 1: self = .tlsRecMidSLD
        case 2: self = .tlsRecSNIExt
        case 3: self = .clientHelloSplit
        default: return nil
        }
    }
}

/// Backend mode mirrored from Rust `BackendMode`.
public enum BackendMode: Int32, Codable, Sendable, CaseIterable {
    case localConnectProxy = 0
    case transparentProxy = 1

    public var displayName: String {
        switch self {
        case .localConnectProxy: "Local Opt-In Proxy (CONNECT / SOCKS5)"
        case .transparentProxy: "NE Transparent Proxy (System Extension)"
        }
    }
}

/// Passive flow outcome mirrored from Rust `FlowOutcome`.
/// Neutral outcomes (`cancelled`, `pathChanged`, `indeterminate`) and
/// `dnsFailure` never penalize a strategy breaker.
public enum FlowOutcome: Int32, Codable, Sendable {
    case success = 0
    case serviceFailure = 1
    case dnsFailure = 2
    case transportFailure = 3
    case cancelled = 4
    case pathChanged = 5
    case indeterminate = 6
}

public struct StrategySupport: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let supported: Bool
    public let reason: String
}

public struct BackendCapabilities: Codable, Sendable, Equatable {
    public let mode: String
    public let supports_direct: Bool
    public let supports_flow_passthrough: Bool
    public let supports_transparent_interception: Bool
    public let supports_packet_split: Bool
    public let supports_fake_packets: Bool
    public let supports_udp_transform: Bool
}

public struct CapabilitiesReport: Codable, Sendable, Equatable {
    public let backend: BackendCapabilities
    public let network_extension_signing: String
    public let strategies: [StrategySupport]
}

public struct DecisionMetrics: Codable, Sendable, Equatable {
    public let direct: UInt64
    public let unmatched: UInt64
    public let excluded: UInt64
    public let unsupported: UInt64
    public let invalid: UInt64
}

public struct SlotMetricsSnapshot: Codable, Sendable, Equatable {
    public let active: UInt64
    public let peak: UInt64
    public let acquired: UInt64
    public let released: UInt64
    public let full: UInt64
}

public struct ByteMetrics: Codable, Sendable, Equatable {
    public let upstream: UInt64
    public let downstream: UInt64
}

public struct OutcomeMetrics: Codable, Sendable, Equatable {
    public let success: UInt64
    public let service_failure: UInt64
    public let dns_failure: UInt64
    public let transport_failure: UInt64
    public let cancelled: UInt64
    public let path_changed: UInt64
    public let indeterminate: UInt64
}

public struct ReloadMetrics: Codable, Sendable, Equatable {
    public let committed: UInt64
    public let rejected: UInt64
}

public struct CalibrationMetrics: Codable, Sendable, Equatable {
    public let executed: UInt64
    public let confirmed: UInt64
    public let rejected: UInt64
}

public struct MetricsSnapshot: Codable, Sendable, Equatable {
    public let generation: UInt64
    public let decisions: DecisionMetrics
    public let slots: SlotMetricsSnapshot
    public let bytes: ByteMetrics
    public let outcomes: OutcomeMetrics
    public let reloads: ReloadMetrics
    public let calibration: CalibrationMetrics
}

public struct UpdateVerification: Codable, Sendable, Equatable {
    public let allowed: Bool
    public let reason: String
    public let target_version: String?
}

/// Single Swift owner. Rust owns the compiled snapshot and never retains Swift buffers.
public final class RustPolicy {
    public enum Failure: Error { case unavailable, rejected }
    public enum Reason: Int32, Sendable { case direct = 0, unmatched, excluded, unsupported, invalid }

    public static let fixture = """
    version=1
    [[rules]]
    pattern="127.0.0.1/32"
    action="allow"
    strategy_candidates=["direct"]
    """

    private let handle: OpaquePointer

    public init() throws {
        guard let value = adpi_v1_create() else { throw Failure.unavailable }
        handle = value
    }

    deinit { adpi_v1_destroy(handle) }

    public func reload(base: String, user: String? = nil) throws {
        let limit = 2 * 1024 * 1024
        guard (1...limit).contains(base.utf8.count),
              user.map({ (1...limit).contains($0.utf8.count) }) ?? true
        else { throw Failure.rejected }
        let result = Array(base.utf8).withUnsafeBufferPointer { rules in
            guard let user else {
                return adpi_v1_reload(handle, rules.baseAddress, rules.count, nil, 0)
            }
            return Array(user.utf8).withUnsafeBufferPointer { custom in
                adpi_v1_reload(handle, rules.baseAddress, rules.count, custom.baseAddress, custom.count)
            }
        }
        guard result == 0 else { throw Failure.rejected }
    }

    public struct Decision: Sendable {
        public let generation: UInt64
        public let reason: Reason
    }

    public func reason(_ host: String) throws -> Reason {
        try evaluate(host).reason
    }

    public func evaluate(_ host: String) throws -> Decision {
        guard (1...254).contains(host.utf8.count) else { throw Failure.rejected }
        let result = Array(host.utf8).withUnsafeBufferPointer {
            adpi_v1_evaluate(handle, $0.baseAddress, $0.count)
        }
        guard result.generation > 0, let reason = Reason(rawValue: result.reason) else { throw Failure.rejected }
        return Decision(generation: result.generation, reason: reason)
    }

    public final class Lease {
        private let slot: OpaquePointer
        public let generation: UInt64
        public let connectMS: UInt64
        public let idleMS: UInt64

        fileprivate init(_ slot: OpaquePointer) {
            self.slot = slot
            generation = adpi_v1_lease_generation(slot)
            let limits = adpi_v1_lease_timeouts(slot)
            connectMS = limits.connect_ms
            idleMS = limits.idle_ms
        }

        deinit { adpi_v1_release(slot) }
    }

    public var activeFlows: Int { adpi_v1_active_flows(handle) }
    public var slotMetrics: AdpiSlotMetrics { adpi_v1_slot_metrics(handle) }

    public func reserveFixture() throws -> Lease {
        guard let slot = adpi_v1_reserve_fixture(handle) else { throw Failure.rejected }
        return Lease(slot)
    }

    public func permitsFixture() throws -> Bool {
        try reason("127.0.0.1") == .direct
    }

    public func metricsJSON() -> String? {
        Self.takeString(adpi_v1_metrics_json(handle))
    }

    public func metricsSnapshot() -> MetricsSnapshot? {
        guard let json = metricsJSON(), let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(MetricsSnapshot.self, from: data)
    }

    public static func capabilitiesJSON(mode: BackendMode) -> String? {
        takeString(adpi_v1_capabilities_json(mode.rawValue))
    }

    public static func capabilities(mode: BackendMode) -> CapabilitiesReport? {
        guard let json = capabilitiesJSON(mode: mode), let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(CapabilitiesReport.self, from: data)
    }

    @discardableResult
    public func recordOutcome(strategy: String = "direct", outcome: FlowOutcome) -> Int32 {
        Array(strategy.utf8).withUnsafeBufferPointer {
            adpi_v1_record_outcome(handle, $0.baseAddress, $0.count, outcome.rawValue)
        }
    }

    public func recordBytes(upstream: UInt64, downstream: UInt64) {
        adpi_v1_record_bytes(handle, upstream, downstream)
    }

    public func selectStrategy(for host: String) -> MacFlowStrategy {
        guard (1...254).contains(host.utf8.count) else { return .direct }
        let code = Array(host.utf8).withUnsafeBufferPointer {
            adpi_v1_select_strategy(handle, $0.baseAddress, $0.count)
        }
        return MacFlowStrategy(cStrategyCode: code) ?? .direct
    }

    @discardableResult
    public func recordDomainOutcome(host: String, strategy: MacFlowStrategy, outcome: FlowOutcome) -> Int32 {
        guard (1...254).contains(host.utf8.count) else { return -1 }
        return Array(host.utf8).withUnsafeBufferPointer {
            adpi_v1_record_domain_outcome(handle, $0.baseAddress, $0.count, strategy.cStrategyCode, outcome.rawValue)
        }
    }

    public static func verifyUpdate(
        manifestJSON: String,
        currentVersion: String,
        expectedTeamID: String,
        expectedBundleID: String,
        expectedIPCVersion: UInt32,
        actualSHA256: String
    ) -> UpdateVerification? {
        let ptr = Array(manifestJSON.utf8).withUnsafeBufferPointer { m in
            Array(currentVersion.utf8).withUnsafeBufferPointer { cur in
                Array(expectedTeamID.utf8).withUnsafeBufferPointer { team in
                    Array(expectedBundleID.utf8).withUnsafeBufferPointer { bundle in
                        Array(actualSHA256.utf8).withUnsafeBufferPointer { sha in
                            adpi_v1_verify_update_json(
                                m.baseAddress, m.count,
                                cur.baseAddress, cur.count,
                                team.baseAddress, team.count,
                                bundle.baseAddress, bundle.count,
                                expectedIPCVersion,
                                sha.baseAddress, sha.count
                            )
                        }
                    }
                }
            }
        }
        guard let json = takeString(ptr), let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(UpdateVerification.self, from: data)
    }

    private static func takeString(_ pointer: UnsafeMutablePointer<CChar>?) -> String? {
        guard let pointer else { return nil }
        defer { adpi_v1_free_string(pointer) }
        return String(cString: pointer)
    }

    /// Split a single TLS `ClientHello` record into two valid TLS records.
    /// Returns `nil` for fail-open passthrough on non-TLS / truncated / no-SNI inputs.
    public static func transformClientHello(mode: MacFlowStrategy, data: Data) -> (Data, Data)? {
        guard let code = mode.cModeCode, !data.isEmpty, data.count <= 5 + 16_384 else {
            return nil
        }
        let outCap = data.count + 5
        var outBuf = [UInt8](repeating: 0, count: outCap)
        let written = data.withUnsafeBytes { raw -> Int in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return adpi_v1_transform_client_hello(code, base, data.count, &outBuf, outCap)
        }
        guard written > 5 else { return nil }
        let len1 = (Int(outBuf[3]) << 8) | Int(outBuf[4])
        let rec2Offset = 5 + len1
        guard rec2Offset > 5, rec2Offset < written else { return nil }
        return (Data(outBuf[0..<rec2Offset]), Data(outBuf[rec2Offset..<written]))
    }

    /// Generate a safe PAC script routing only allowed domains to `127.0.0.1:<proxyPort>`.
    public static func generatePAC(base: String, user: String? = nil, proxyPort: UInt16) -> String? {
        let baseBytes = Array(base.utf8)
        guard !baseBytes.isEmpty else { return nil }
        let ptr: UnsafeMutablePointer<CChar>? = baseBytes.withUnsafeBufferPointer { rules in
            guard let user, !user.isEmpty else {
                return adpi_v1_generate_pac(rules.baseAddress, rules.count, nil, 0, proxyPort)
            }
            return Array(user.utf8).withUnsafeBufferPointer { custom in
                adpi_v1_generate_pac(rules.baseAddress, rules.count, custom.baseAddress, custom.count, proxyPort)
            }
        }
        return takeString(ptr)
    }
}

/// Thread-safe handle wrapping a single `RustPolicy` instance guarded by an `NSLock`.
public final class AdaptivePolicyHandle: @unchecked Sendable {
    private let lock = NSLock()
    private let policy: RustPolicy

    public init() throws {
        self.policy = try RustPolicy()
    }

    public func reload(base: String, user: String? = nil) throws {
        lock.lock()
        defer { lock.unlock() }
        try policy.reload(base: base, user: user)
    }

    public func selectStrategy(for host: String) -> MacFlowStrategy {
        lock.lock()
        defer { lock.unlock() }
        return policy.selectStrategy(for: host)
    }

    @discardableResult
    public func recordDomainOutcome(host: String, strategy: MacFlowStrategy, outcome: FlowOutcome) -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        return policy.recordDomainOutcome(host: host, strategy: strategy, outcome: outcome)
    }

    public func recordBytes(upstream: UInt64, downstream: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        policy.recordBytes(upstream: upstream, downstream: downstream)
    }

    @discardableResult
    public func recordOutcome(strategy: String = "direct", outcome: FlowOutcome) -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        return policy.recordOutcome(strategy: strategy, outcome: outcome)
    }

    public func evaluate(_ host: String) throws -> RustPolicy.Decision {
        lock.lock()
        defer { lock.unlock() }
        return try policy.evaluate(host)
    }

    public func reason(_ host: String) throws -> RustPolicy.Reason {
        lock.lock()
        defer { lock.unlock() }
        return try policy.reason(host)
    }

    public func metricsSnapshot() -> MetricsSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        return policy.metricsSnapshot()
    }
}
