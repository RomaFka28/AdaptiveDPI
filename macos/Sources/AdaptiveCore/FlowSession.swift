/// One admitted fixture at a time. Callbacks retain only the accounting token.
/// The lease belongs exclusively to this session, even during cancellation.
@MainActor
public final class FlowSession {
    private let policy: RustPolicy
    private var lease: RustPolicy.Lease?
    public private(set) var current: Accounting?
    public private(set) var available = false
    private var closing = false

    public init(policy: RustPolicy) {
        self.policy = policy
    }

    /// The caller must retire this flow before accepting a new one.
    public func pathChanged(available: Bool) -> Accounting? {
        self.available = available
        return available ? nil : current
    }

    public func admit() throws -> Accounting {
        guard available, current == nil, !closing else { throw RustPolicy.Failure.rejected }
        let slot = try policy.reserveFixture()
        let deadline = FlowDeadline(connectMS: slot.connectMS, idleMS: min(slot.idleMS, 3000))
        let run = Accounting(expected: 65537, generation: slot.generation, deadline: deadline)
        lease = slot
        current = run
        return run
    }

    /// Invalidate callbacks before cancelling I/O. A late callback from an old
    /// connection must never release the new lease, even in the same generation.
    @discardableResult
    public func finish(_ run: Accounting, pathLost: Bool = false, cancel: () -> Void) -> Bool {
        guard current === run else { return false }
        if pathLost { available = false }
        current = nil
        closing = true
        cancel()
        lease = nil
        closing = false
        return true
    }
}
