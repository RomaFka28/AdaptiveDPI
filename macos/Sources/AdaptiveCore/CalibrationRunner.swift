import Foundation

/// Hard-bounded budget for explicit on-command active calibration.
public struct CalibrationBudget: Sendable, Equatable {
    public static let maxAllowedProbes = 3
    public static let maxAllowedProbeTimeoutMS: UInt64 = 5_000
    public static let maxAllowedTotalBytes: UInt64 = 262_144

    public let maxProbes: Int
    public let perProbeTimeoutMS: UInt64
    public let maxTotalBytes: UInt64

    public init(
        maxProbes: Int = Self.maxAllowedProbes,
        perProbeTimeoutMS: UInt64 = Self.maxAllowedProbeTimeoutMS,
        maxTotalBytes: UInt64 = Self.maxAllowedTotalBytes
    ) throws {
        guard (1...Self.maxAllowedProbes).contains(maxProbes),
              (1...Self.maxAllowedProbeTimeoutMS).contains(perProbeTimeoutMS),
              (1...Self.maxAllowedTotalBytes).contains(maxTotalBytes) else {
            throw CalibrationError.budgetExceeded
        }
        self.maxProbes = maxProbes
        self.perProbeTimeoutMS = perProbeTimeoutMS
        self.maxTotalBytes = maxTotalBytes
    }
}

public enum CalibrationError: Error, Equatable, Sendable {
    case budgetExceeded
    case explicitCommandRequired
    case unsupportedStrategy(String)
}

public struct CalibrationProbeResult: Sendable, Equatable {
    public let strategyID: String
    public let bytesUsed: UInt64
    public let elapsedMS: UInt64
    public let outcome: FlowOutcome
    public let isConfirmation: Bool

    public init(
        strategyID: String,
        bytesUsed: UInt64,
        elapsedMS: UInt64,
        outcome: FlowOutcome,
        isConfirmation: Bool
    ) {
        self.strategyID = strategyID
        self.bytesUsed = bytesUsed
        self.elapsedMS = elapsedMS
        self.outcome = outcome
        self.isConfirmation = isConfirmation
    }
}

public enum CalibrationVerdict: Sendable, Equatable {
    case confirmed(strategyID: String, probesUsed: Int, bytesUsed: UInt64)
    case rejected(reason: String, probesUsed: Int, bytesUsed: UInt64)
}

/// Runs explicit-command-only bounded calibration isolated from passive stats.
/// Never auto-runs on launch and never promotes an unconfirmed candidate.
public struct CalibrationRunner: Sendable {
    public static let supportedMacCandidates: Set<String> = ["tier1_fake_tls", "tier0_tls_split", "direct"]

    public let budget: CalibrationBudget

    public init(budget: CalibrationBudget = try! CalibrationBudget()) {
        self.budget = budget
    }

    public func run(
        userConfirmed: Bool,
        candidates: [String],
        probe: @Sendable (String, Bool) async -> CalibrationProbeResult
    ) async throws -> CalibrationVerdict {
        guard userConfirmed else { throw CalibrationError.explicitCommandRequired }
        var probesUsed = 0
        var bytesUsed: UInt64 = 0

        for candidate in candidates {
            guard Self.supportedMacCandidates.contains(candidate) else {
                // Only strategies genuinely supported on macOS may be probed.
                continue
            }
            guard probesUsed + 1 <= budget.maxProbes else { break }
            let initial = await probe(candidate, false)
            probesUsed += 1
            bytesUsed += initial.bytesUsed
            guard initial.elapsedMS <= budget.perProbeTimeoutMS,
                  bytesUsed <= budget.maxTotalBytes else {
                return .rejected(reason: "budget_exceeded", probesUsed: probesUsed, bytesUsed: bytesUsed)
            }
            guard initial.outcome == .success else { continue }

            // Independent confirmation probe is mandatory before committing.
            guard probesUsed + 1 <= budget.maxProbes else {
                return .rejected(
                    reason: "missing_independent_confirmation",
                    probesUsed: probesUsed,
                    bytesUsed: bytesUsed
                )
            }
            let confirmation = await probe(candidate, true)
            probesUsed += 1
            bytesUsed += confirmation.bytesUsed
            guard confirmation.elapsedMS <= budget.perProbeTimeoutMS,
                  bytesUsed <= budget.maxTotalBytes else {
                return .rejected(reason: "budget_exceeded", probesUsed: probesUsed, bytesUsed: bytesUsed)
            }
            if confirmation.outcome == .success {
                return .confirmed(strategyID: candidate, probesUsed: probesUsed, bytesUsed: bytesUsed)
            }
        }
        return .rejected(reason: "no_passing_candidate", probesUsed: probesUsed, bytesUsed: bytesUsed)
    }
}
