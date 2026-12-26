import AdaptiveCore
import Foundation
import Network

// A read is issued only when the previous send has completed.
enum Transfer: Equatable {
    case forward(Data, final: Bool)
    case fail

    static func next(_ bytes: Data?, eof: Bool, failed: Bool) -> Transfer {
        guard !failed, eof || bytes?.isEmpty == false else { return .fail }
        return .forward(bytes ?? Data(), final: eof)
    }
}

private enum Stage: String {
    case accounting, read, write, response, truncated, port, listen, scope
    case clientSend, relayInit, timeout, setup
}

private func stop(_ stage: Stage) -> Never {
    fail(stage.rawValue)
}

private func fail(_ reason: String, endpoint: FlowDeadline.Endpoint? = nil, code: Int32? = nil) -> Never {
    var report = ["event": "loopback_failed", "reason": reason]
    if let endpoint { report["endpoint"] = String(describing: endpoint) }
    if let code { report["errno"] = String(code) }
    if let data = try? JSONSerialization.data(withJSONObject: report) {
        FileHandle.standardError.write(data)
    }
    exit(1)
}

// All Network.framework callbacks below are delivered on the main queue.
@MainActor
private final class Relay {
    struct Fault {
        let reason: String
        var endpoint: FlowDeadline.Endpoint?
        var code: Int32?
        var pathLost = false
    }

    let run: Accounting
    private let injectLoss: Bool
    private(set) var interruptedBytes = 0
    private var connections: [NWConnection] = []
    private var listeners: [NWListener] = []
    private var completion: (@MainActor (Relay, Fault?) -> Void)?

    init(run: Accounting, injectLoss: Bool, completion: @escaping @MainActor (Relay, Fault?) -> Void) {
        self.run = run
        self.injectLoss = injectLoss
        self.completion = completion
    }

    func cancel() {
        completion = nil
        for listener in listeners { listener.cancel() }
        for connection in connections { connection.cancel() }
        listeners.removeAll()
        connections.removeAll()
    }

    private func stop(_ stage: Stage, error: NWError? = nil) {
        // A read/write failure may be delivered before the path notification.
        if case .posix(let posix) = error, posix == .ENETDOWN || posix == .ENETUNREACH {
            observe(.pathUnavailable, code: posix.rawValue)
            return
        }
        completion?(self, Fault(reason: stage.rawValue))
    }

    func observe(_ event: FlowDeadline.Event? = nil, endpoint: FlowDeadline.Endpoint? = nil,
                 code: Int32? = nil) {
        if let failure = run.deadline.check(event) {
            completion?(self, Fault(reason: failure.rawValue, endpoint: endpoint, code: code,
                                    pathLost: failure == .pathLost))
        }
    }

    private func watch() {
        observe()
        guard completion != nil else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(50)) { [weak self] in self?.watch() }
    }

    private func start(_ connection: NWConnection, as endpoint: FlowDeadline.Endpoint) {
        connections.append(connection)
        connection.stateUpdateHandler = { [weak self] state in
            MainActor.assumeIsolated {
                guard let self, self.completion != nil, !self.run.isClosing(endpoint) else { return }
                switch state {
                case .ready: self.observe(.ready(endpoint))
                case .waiting: self.observe(.lost(endpoint))
                case .failed(let error):
                    var code: Int32?
                    if case .posix(let posix) = error { code = posix.rawValue }
                    let lost = code == ENETDOWN || code == ENETUNREACH
                    self.observe(lost ? .pathUnavailable : .failed, endpoint: endpoint, code: code)
                case .cancelled: self.observe(.cancelled)
                default: break
                }
            }
        }
        connection.viabilityUpdateHandler = { [weak self] viable in
            MainActor.assumeIsolated {
                guard !viable, let self, self.completion != nil, !self.run.isClosing(endpoint) else { return }
                self.observe(.lost(endpoint))
            }
        }
        connection.start(queue: .main)
    }

    private func account(_ leg: Accounting.Leg, bytes: Int, final: Bool) {
        observe(.progress)
        guard completion != nil else { return }
        switch run.record(leg, bytes: bytes, final: final) {
        case .pending:
            // Drop this fixture's path after a real write, before the next read.
            if injectLoss && interruptedBytes == 0 && leg == .upstream && bytes > 0 && !final {
                interruptedBytes = bytes
                observe(.lost(.outbound))
            }
        case .invalid: stop(.accounting)
        case .complete: completion?(self, nil)
        }
    }

    private func pump(_ source: NWConnection, _ destination: NWConnection, _ leg: Accounting.Leg) {
        source.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, eof, error in
            MainActor.assumeIsolated {
                guard let self, self.completion != nil else { return }
                guard case let .forward(chunk, final) = Transfer.next(data, eof: eof, failed: error != nil)
                else { return self.stop(.read, error: error) }
                if final { self.run.receivedEOF(leg) }
                destination.send(content: chunk.isEmpty ? nil : chunk,
                                 contentContext: final ? .finalMessage : .defaultMessage,
                                 isComplete: true, completion: .contentProcessed { [weak self] error in
                    MainActor.assumeIsolated {
                        guard let self, self.completion != nil else { return }
                        guard error == nil else { return self.stop(.write, error: error) }
                        self.account(leg, bytes: chunk.count, final: final)
                        if !final && self.completion != nil { self.pump(source, destination, leg) }
                    }
                })
            }
        }
    }

    private func connect(_ port: NWEndpoint.Port) -> NWConnection {
        NWConnection(host: "127.0.0.1", port: port, using: .tcp)
    }

    private func listen(accept: @escaping @MainActor (Relay, NWConnection) -> Void,
                        ready: @escaping @MainActor (Relay, NWEndpoint.Port) -> Void) throws {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        listeners.append(listener)
        listener.newConnectionLimit = 1
        listener.newConnectionHandler = { [weak self, weak listener] connection in
            MainActor.assumeIsolated {
                listener?.cancel()
                guard let self, self.completion != nil else { return connection.cancel() }
                accept(self, connection)
            }
        }
        listener.stateUpdateHandler = { [weak self, weak listener] state in
            MainActor.assumeIsolated {
                guard let self, self.completion != nil else { return }
                switch state {
                case .ready:
                    guard let port = listener?.port else { return self.stop(.port) }
                    ready(self, port)
                case .failed: self.stop(.listen)
                default: break
                }
            }
        }
        listener.start(queue: .main)
    }

    private func verify(_ connection: NWConnection, _ expected: Data, offset: Int = 0) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, eof, error in
            MainActor.assumeIsolated {
                guard let self, self.completion != nil else { return }
                let chunk = data ?? Data()
                guard error == nil, expected.dropFirst(offset).starts(with: chunk),
                      eof || !chunk.isEmpty else { return self.stop(.response, error: error) }
                let count = offset + chunk.count
                if eof {
                    guard count == expected.count else { return self.stop(.truncated) }
                    self.account(.verified, bytes: count, final: true)
                    return
                }
                self.verify(connection, expected, offset: count)
            }
        }
    }

    private func client(to port: NWEndpoint.Port) {
        let client = connect(port)
        let seed = injectLoss ? 73 : 0
        let payload = Data((0..<run.expected).map { UInt8(truncatingIfNeeded: $0 + seed) })
        start(client, as: .client)
        client.send(content: payload, contentContext: .finalMessage, isComplete: true,
                    completion: .contentProcessed { [weak self] error in
            MainActor.assumeIsolated {
                guard let self, self.completion != nil else { return }
                guard error == nil else { return self.stop(.clientSend, error: error) }
                self.account(.sent, bytes: payload.count, final: true)
            }
        })
        verify(client, payload)
    }

    func begin() throws {
        watch()
        try listen { relay, echo in
            relay.start(echo, as: .echo)
            relay.pump(echo, echo, .echo)
        } ready: { relay, origin in
            do {
                try relay.listen { relay, inbound in
                    let outbound = relay.connect(origin)
                    relay.start(inbound, as: .inbound)
                    relay.start(outbound, as: .outbound)
                    relay.pump(inbound, outbound, .upstream)
                    relay.pump(outbound, inbound, .downstream)
                } ready: { relay, port in relay.client(to: port) }
            } catch { relay.stop(.relayInit) }
        }
    }
}

/// Only new, independently generated requests may follow a lost path.
@MainActor
private final class Fixture {
    private let policy: RustPolicy
    private let session: FlowSession
    private let recovery: Bool
    private var monitor: NWPathMonitor?
    private var observation = UUID()
    private var active: Relay?
    private var interruption: (generation: UInt64, bytes: Int)?
    private var peak = 0

    init(policy: RustPolicy, recovery: Bool) {
        self.policy = policy
        self.session = FlowSession(policy: policy)
        self.recovery = recovery
    }

    func begin() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [self] in
            if let active { retire(active) }
            stop(.timeout)
        }
        observePath()
    }

    private func observePath() {
        monitor?.cancel()
        let next = NWPathMonitor(requiredInterfaceType: .loopback)
        monitor = next
        let token = UUID()
        observation = token
        next.pathUpdateHandler = { [weak self] path in
            MainActor.assumeIsolated {
                guard let self, self.observation == token else { return }
                let up = path.status == .satisfied
                if let lost = self.session.pathChanged(available: up) {
                    guard let relay = self.active, relay.run === lost else { stop(.accounting) }
                    relay.observe(.pathUnavailable)
                } else if up && self.session.current == nil {
                    self.open()
                }
            }
        }
        next.start(queue: .main)
    }

    private func open() {
        do {
            let run = try session.admit()
            let relay = Relay(run: run, injectLoss: recovery && interruption == nil) { [weak self] relay, fault in
                self?.finished(relay, fault)
            }
            active = relay
            peak = max(peak, policy.activeFlows)
            guard policy.activeFlows == 1 else { retire(relay); stop(.accounting) }
            do { try relay.begin() }
            catch { retire(relay); stop(.setup) }
        } catch { stop(.scope) }
    }

    private func retire(_ relay: Relay, pathLost: Bool = false) {
        guard session.finish(relay.run, pathLost: pathLost, cancel: relay.cancel) else { stop(.accounting) }
        active = nil
        guard policy.activeFlows == 0 else { stop(.accounting) }
    }

    private func finished(_ relay: Relay, _ fault: Relay.Fault?) {
        guard active === relay else { return }
        let run = relay.run
        retire(relay, pathLost: fault?.pathLost == true)
        if let fault {
            guard recovery, interruption == nil, fault.pathLost else {
                fail(fault.reason, endpoint: fault.endpoint, code: fault.code)
            }
            interruption = (run.generation, relay.interruptedBytes)
            // The test changes policy only during its own scripted interruption.
            if relay.interruptedBytes > 0 {
                do { try policy.reload(base: RustPolicy.fixture) } catch { stop(.setup) }
            }
            observePath()
            return
        }
        monitor?.cancel()
        var report: [String: Any] = [
            "event": "loopback_complete", "generation": run.generation,
            "upstream_bytes": run.expected, "downstream_bytes": run.expected,
            "verified_bytes": run.expected, "eof": true
        ]
        if recovery {
            guard let interruption else { stop(.accounting) }
            report["event"] = "loopback_recovered"
            report["loss"] = interruption.bytes > 0 ? "simulated" : "observed"
            report["interrupted_bytes"] = interruption.bytes
            report["released_generation"] = interruption.generation
            report["peak_flows"] = peak
            report["active_flows"] = policy.activeFlows
        }
        guard let data = try? JSONSerialization.data(withJSONObject: report, options: .sortedKeys)
        else { stop(.accounting) }
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([10]))
        exit(0)
    }
}

private final class ProxyStateBox: @unchecked Sendable {
    private let lock = NSLock()
    private var resolvedPort: UInt16?
    private var resolvedError: String?
    private var signaled = false
    private let semaphore: DispatchSemaphore

    init(semaphore: DispatchSemaphore) {
        self.semaphore = semaphore
    }

    func resolve(port: UInt16) {
        lock.lock()
        guard !signaled else { lock.unlock(); return }
        signaled = true
        resolvedPort = port
        lock.unlock()
        semaphore.signal()
    }

    func resolve(error: String) {
        lock.lock()
        guard !signaled else { lock.unlock(); return }
        signaled = true
        resolvedError = error
        lock.unlock()
        semaphore.signal()
    }

    var result: (port: UInt16?, error: String?) {
        lock.lock()
        defer { lock.unlock() }
        return (resolvedPort, resolvedError)
    }
}

private func serveProxy(args: [String]) -> Never {
    guard args.count == 3 || (args.count == 5 && args[3] == "--timeout"),
          let port = UInt16(args[1]) else {
        fail("invalid_args")
    }
    let strategyArg = args[2]
    let isAdaptive = strategyArg == "adaptive"
    let fixedStrategy: MacFlowStrategy?
    if isAdaptive {
        fixedStrategy = nil
    } else {
        guard let parsed = MacFlowStrategy(rawValue: strategyArg) else {
            fail("invalid_args")
        }
        fixedStrategy = parsed
    }
    let timeoutSeconds: Int
    if args.count == 5 {
        guard let parsed = Int(args[4]), (1...60).contains(parsed) else {
            fail("invalid_timeout")
        }
        timeoutSeconds = parsed
    } else {
        timeoutSeconds = 15
    }

    let adaptiveHandle: AdaptivePolicyHandle?
    if isAdaptive {
        guard let handle = try? AdaptivePolicyHandle() else {
            fail("policy_init_failed")
        }
        let domainsURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("config/domains.toml")
        if let text = try? String(contentsOf: domainsURL, encoding: .utf8), !text.isEmpty {
            try? handle.reload(base: text)
        }
        adaptiveHandle = handle
    } else {
        adaptiveHandle = nil
    }

    let selectCb: (@Sendable (String) -> MacFlowStrategy)?
    let outcomeCb: (@Sendable (String, MacFlowStrategy, FlowOutcome) -> Void)?
    if let handle = adaptiveHandle {
        selectCb = { host in handle.selectStrategy(for: host) }
        outcomeCb = { host, strat, outcome in
            _ = handle.recordDomainOutcome(host: host, strategy: strat, outcome: outcome)
        }
    } else {
        selectCb = nil
        outcomeCb = nil
    }

    let listeningSem = DispatchSemaphore(value: 0)
    let box = ProxyStateBox(semaphore: listeningSem)
    let proxy = LocalProxyServer(
        config: LocalProxyServer.Config(
            port: port,
            allowLoopbackTargetsForTests: false,
            strategy: fixedStrategy ?? .direct
        ),
        evaluatePolicy: { _ in .direct },
        selectStrategy: selectCb,
        onDomainOutcome: outcomeCb,
        onStateChange: { state in
            switch state {
            case .listening(let boundPort):
                box.resolve(port: boundPort)
            case .failed(let message):
                box.resolve(error: message)
            default:
                break
            }
        }
    )

    do {
        try proxy.start()
    } catch {
        fail("proxy_start_failed")
    }

    guard listeningSem.wait(timeout: .now() + .seconds(5)) == .success,
          let boundPort = box.result.port else {
        proxy.stop()
        fail(box.result.error != nil ? "proxy_failed" : "listen_timeout")
    }

    let reportedStrategy = isAdaptive ? "adaptive" : (fixedStrategy?.rawValue ?? "direct")
    print(#"{"event":"proxy_listening","port":\#(boundPort),"strategy":"\#(reportedStrategy)"}"#)
    fflush(stdout)

    let shutdownSem = DispatchSemaphore(value: 0)
    let signalQueue = DispatchQueue(label: "com.adaptivedpi.flowlab.signals")
    signal(SIGTERM, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    let sigterm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: signalQueue)
    let sigint = DispatchSource.makeSignalSource(signal: SIGINT, queue: signalQueue)
    sigterm.setEventHandler { shutdownSem.signal() }
    sigint.setEventHandler { shutdownSem.signal() }
    sigterm.resume()
    sigint.resume()

    _ = shutdownSem.wait(timeout: .now() + .seconds(timeoutSeconds))

    sigterm.cancel()
    sigint.cancel()
    proxy.stop()
    print(#"{"event":"proxy_stopped","port":\#(boundPort)}"#)
    fflush(stdout)
    exit(0)
}

@main
struct FlowLab {
    @MainActor static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "--serve-proxy" {
            serveProxy(args: args)
        }
        guard args == ["--loopback"] || args == ["--loopback-recovery"] || args == ["--check-policy"] else {
            print("Offline. Use --check-policy, --loopback, --loopback-recovery, or --serve-proxy <port> <adaptive|direct|macos_tlsrec_midsld|macos_tlsrec_sniext|macos_clienthello_split> [--timeout <seconds>].")
            return
        }
        do {
            let policy = try RustPolicy()
            try policy.reload(base: RustPolicy.fixture)
            if args == ["--check-policy"] {
                let lease = try policy.reserveFixture()
                guard try policy.reason("127.0.0.2") == .unmatched else { stop(.scope) }
                print(#"{"event":"policy_checked","abi":1,"generation":\#(lease.generation),"decision":"direct","network_tested":false}"#)
                return
            }
            let fixture = Fixture(policy: policy, recovery: args == ["--loopback-recovery"])
            fixture.begin()
            withExtendedLifetime(fixture) { dispatchMain() }
        } catch { stop(.setup) }
    }
}
