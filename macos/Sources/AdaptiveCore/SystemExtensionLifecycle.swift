import Foundation

/// Honest lifecycle states for the `NETransparentProxyProvider` system extension.
public enum SystemExtensionState: Equatable, Sendable {
    case signingBlocked(reason: String)
    case notInstalled
    case installing
    case needsUserApproval
    case active(providerVersion: String, ruleGeneration: UInt64)
    case needsReboot
    case deactivating
    case failed(reason: String)

    public var isTransparentReady: Bool {
        if case .active = self { return true }
        return false
    }

    public var shortLabel: String {
        switch self {
        case .signingBlocked: "BLOCKED (требуется Apple Developer Team)"
        case .notInstalled: "Не установлено"
        case .installing: "Установка..."
        case .needsUserApproval: "Ожидает разрешения пользователя"
        case .active: "Активно"
        case .needsReboot: "Требуется перезагрузка"
        case .deactivating: "Деактивация..."
        case .failed: "Ошибка"
        }
    }
}

/// Events emitted by an `OSSystemExtensionRequestDelegate` or signing probe.
public enum SystemExtensionEvent: Equatable, Sendable {
    case signingUnavailable(reason: String)
    case requestSubmitted
    case needsApproval
    case completed(providerVersion: String, ruleGeneration: UInt64)
    case completedRequiresReboot
    case deactivationSubmitted
    case deactivated
    case failed(reason: String)
}

/// Decoupled state machine for system extension lifecycle transitions.
/// Never claims `.active` without an explicit `.completed` event carrying
/// verified provider version and rule generation.
public struct SystemExtensionLifecycle: Sendable {
    public private(set) var state: SystemExtensionState

    public init(hasValidSigningIdentity: Bool) {
        if hasValidSigningIdentity {
            state = .notInstalled
        } else {
            state = .signingBlocked(
                reason: "0 valid code-signing identities; Apple Developer Team & Network Extension profile required"
            )
        }
    }

    @discardableResult
    public mutating func apply(_ event: SystemExtensionEvent) -> SystemExtensionState {
        switch event {
        case .signingUnavailable(let reason):
            state = .signingBlocked(reason: reason)
        case .requestSubmitted:
            guard case .signingBlocked = state else {
                state = .installing
                return state
            }
        case .needsApproval:
            if state == .installing {
                state = .needsUserApproval
            }
        case .completed(let version, let generation):
            if state == .installing || state == .needsUserApproval {
                state = .active(providerVersion: version, ruleGeneration: generation)
            }
        case .completedRequiresReboot:
            if state == .installing || state == .needsUserApproval {
                state = .needsReboot
            }
        case .deactivationSubmitted:
            if state.isTransparentReady || state == .needsUserApproval || state == .needsReboot {
                state = .deactivating
            }
        case .deactivated:
            if state == .deactivating {
                state = .notInstalled
            }
        case .failed(let reason):
            state = .failed(reason: reason)
        }
        return state
    }
}

/// Metadata supplied to `NETransparentProxyProvider.handleNewFlow(_:)` before
/// accepting a flow.
public struct FlowAdmissionMetadata: Sendable, Equatable {
    public let host: String?
    public let isUDP: Bool
    public let isLoopbackOrLocal: Bool
    public let isSelfProcess: Bool
    public let hasAmbiguousECH: Bool

    public init(
        host: String?,
        isUDP: Bool,
        isLoopbackOrLocal: Bool = false,
        isSelfProcess: Bool = false,
        hasAmbiguousECH: Bool = false
    ) {
        self.host = host
        self.isUDP = isUDP
        self.isLoopbackOrLocal = isLoopbackOrLocal
        self.isSelfProcess = isSelfProcess
        self.hasAmbiguousECH = hasAmbiguousECH
    }
}

/// Decoupled admission verdict modeling `NETransparentProxyProvider.handleNewFlow`.
/// Returning `shouldClaim = false` leaves the flow direct in the OS stack.
public struct FlowAdmissionVerdict: Sendable, Equatable {
    public let shouldClaim: Bool
    public let reason: String
}

/// Enforces all fail-open invariants before claiming any flow in a transparent
/// proxy provider. Never overrides DNS and leaves UDP direct.
public enum TransparentFlowGate {
    public static func evaluate(
        metadata: FlowAdmissionMetadata,
        policyReason: (String) throws -> RustPolicy.Reason,
        hasAvailableSlot: Bool
    ) -> FlowAdmissionVerdict {
        if metadata.isSelfProcess {
            return FlowAdmissionVerdict(shouldClaim: false, reason: "self_loop_prevention")
        }
        if metadata.isLoopbackOrLocal {
            return FlowAdmissionVerdict(shouldClaim: false, reason: "local_or_loopback")
        }
        if metadata.isUDP {
            // UDP remains direct until dedicated real-world validation completes.
            return FlowAdmissionVerdict(shouldClaim: false, reason: "udp_direct_until_validated")
        }
        if metadata.hasAmbiguousECH {
            return FlowAdmissionVerdict(shouldClaim: false, reason: "ambiguous_ech")
        }
        guard hasAvailableSlot else {
            return FlowAdmissionVerdict(shouldClaim: false, reason: "capacity_full")
        }
        guard let host = metadata.host, !host.isEmpty else {
            return FlowAdmissionVerdict(shouldClaim: false, reason: "unknown_host")
        }
        do {
            let decision = try policyReason(host)
            switch decision {
            case .direct:
                // Even explicit direct stays unclaimed in the OS stack for zero overhead.
                return FlowAdmissionVerdict(shouldClaim: false, reason: "explicit_direct")
            case .excluded:
                return FlowAdmissionVerdict(shouldClaim: false, reason: "excluded")
            case .unmatched:
                return FlowAdmissionVerdict(shouldClaim: false, reason: "unmatched")
            case .unsupported:
                return FlowAdmissionVerdict(shouldClaim: false, reason: "unsupported_strategy_direct")
            case .invalid:
                return FlowAdmissionVerdict(shouldClaim: false, reason: "invalid_host")
            }
        } catch {
            return FlowAdmissionVerdict(shouldClaim: false, reason: "policy_error")
        }
    }
}
