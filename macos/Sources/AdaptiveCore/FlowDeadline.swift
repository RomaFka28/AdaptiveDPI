import Dispatch
import os

/// One relay fixture. All four TCP endpoints must become ready before the connect deadline.
public final class FlowDeadline: Sendable {
    public enum Endpoint: CaseIterable, Sendable { case client, inbound, outbound, echo }
    public enum Failure: String, Sendable { case connectTimeout, idleTimeout, pathLost, connectionFailed, cancelled }
    public enum Event: Sendable { case ready(Endpoint), lost(Endpoint), pathUnavailable, progress, failed, cancelled }

    private struct State {
        var ready: Set<Endpoint> = []
        var lastProgress: UInt64
        var failure: Failure?
    }

    private let start: UInt64
    private let connect: UInt64
    private let idle: UInt64
    private let state: OSAllocatedUnfairLock<State>

    public init(connectMS: UInt64, idleMS: UInt64, now: UInt64 = DispatchTime.now().uptimeNanoseconds) {
        start = now
        connect = connectMS * 1_000_000
        idle = idleMS * 1_000_000
        state = OSAllocatedUnfairLock(initialState: State(lastProgress: now))
    }

    // One monotonic time source. A delayed callback cannot revive an expired flow.
    public func check(_ event: Event? = nil, now: UInt64 = DispatchTime.now().uptimeNanoseconds) -> Failure? {
        state.withLock { state in
            if let failure = state.failure { return failure }
            let connected = state.ready.count == Endpoint.allCases.count
            let reference = connected ? state.lastProgress : start
            if now >= reference && now - reference >= (connected ? idle : connect) {
                state.failure = connected ? .idleTimeout : .connectTimeout
                return state.failure
            }
            switch event {
            case .ready(let endpoint):
                if state.ready.insert(endpoint).inserted {
                    state.lastProgress = max(state.lastProgress, now)
                }
            case .lost(let endpoint):
                if state.ready.contains(endpoint) { state.failure = .pathLost }
            case .pathUnavailable: state.failure = .pathLost
            case .progress: state.lastProgress = max(state.lastProgress, now)
            case .failed: state.failure = .connectionFailed
            case .cancelled: state.failure = .cancelled
            case nil: break
            }
            return state.failure
        }
    }
}
