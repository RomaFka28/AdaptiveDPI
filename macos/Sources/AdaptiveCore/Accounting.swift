import os

/// One bounded fixture. Only byte counts and EOF flags survive each callback.
public final class Accounting: Sendable {
    public enum Leg: CaseIterable, Sendable { case upstream, downstream, verified, echo, sent }
    public enum Result: Sendable { case pending, complete, invalid }

    private struct Progress {
        var bytes = 0
        var finished = false
    }

    private struct State {
        var legs: [Leg: Progress] = [:]
        var readEOF: Set<Leg> = []
        var failed = false
    }

    public let deadline: FlowDeadline
    public let generation: UInt64
    public let expected: Int
    private let state = OSAllocatedUnfairLock(initialState: State())

    public init(expected: Int, generation: UInt64 = 0,
                deadline: FlowDeadline = FlowDeadline(connectMS: 3000, idleMS: 3000)) {
        self.deadline = deadline
        self.generation = generation
        precondition(expected >= 0)
        self.expected = expected
    }

    // EOF on the source can precede the last send completion on its destination.
    public func receivedEOF(_ leg: Leg) {
        state.withLock { state in
            _ = state.readEOF.insert(leg)
        }
    }

    // Network.framework can report a terminal state while other endpoints drain.
    // After either half closes, the outstanding I/O callbacks own the final verdict.
    // Success still requires all five legs, exact lengths and EOF before the deadline.
    public func isClosing(_ endpoint: FlowDeadline.Endpoint) -> Bool {
        state.withLock { state in
            func finished(_ leg: Leg) -> Bool { state.legs[leg]?.finished == true }
            switch endpoint {
            case .echo: return state.readEOF.contains(.echo)
            case .inbound: return state.readEOF.contains(.upstream) || finished(.downstream)
            case .outbound: return state.readEOF.contains(.downstream) || finished(.upstream)
            case .client: return finished(.verified) || finished(.sent)
            }
        }
    }

    public func record(_ leg: Leg, bytes: Int, final: Bool) -> Result {
        state.withLock { state in
            var progress = state.legs[leg] ?? Progress()
            guard !state.failed, !progress.finished, bytes >= 0,
                  bytes <= expected - progress.bytes,
                  !final || bytes == expected - progress.bytes else {
                state.failed = true
                return .invalid
            }
            progress.bytes += bytes
            progress.finished = final
            state.legs[leg] = progress
            return Leg.allCases.allSatisfy { state.legs[$0]?.finished == true } ? .complete : .pending
        }
    }
}
