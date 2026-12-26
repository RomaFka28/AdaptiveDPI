import Foundation
import Network

/// Tiny loopback-only (`127.0.0.1`) HTTP server serving `adaptivedpi.pac`.
/// Never modifies system proxy settings automatically.
public final class PACServer: @unchecked Sendable {
    public enum State: Equatable, Sendable {
        case stopped
        case listening(port: UInt16)
        case failed(String)
    }

    private let queue = DispatchQueue(label: "com.adaptivedpi.mac.pac-server")
    private let lock = NSLock()
    private var listener: NWListener?
    private var pacBody: String
    private var state: State = .stopped
    private let requestedPort: UInt16
    private let onStateChange: (@Sendable (State) -> Void)?

    public init(
        port: UInt16 = 10809,
        initialPAC: String = "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n",
        onStateChange: (@Sendable (State) -> Void)? = nil
    ) {
        self.requestedPort = port
        self.pacBody = initialPAC
        self.onStateChange = onStateChange
    }

    public var currentState: State {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    public func updatePAC(_ next: String) {
        lock.lock()
        pacBody = next
        lock.unlock()
    }

    public func start() throws {
        guard let nwPort = NWEndpoint.Port(rawValue: requestedPort) else {
            throw NSError(domain: "PACServer", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid PAC port"])
        }
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: nwPort)
        params.allowLocalEndpointReuse = true

        let newListener = try NWListener(using: params)
        newListener.stateUpdateHandler = { [weak self, weak newListener] next in
            guard let self else { return }
            switch next {
            case .ready:
                let actual = newListener?.port?.rawValue ?? self.requestedPort
                self.setState(.listening(port: actual))
            case .failed(let err):
                self.setState(.failed(err.localizedDescription))
                self.stop()
            case .cancelled:
                self.setState(.stopped)
            default:
                break
            }
        }
        newListener.newConnectionHandler = { [weak self] conn in
            self?.handle(conn)
        }
        lock.lock()
        listener = newListener
        lock.unlock()
        newListener.start(queue: queue)
    }

    public func stop() {
        lock.lock()
        let active = listener
        listener = nil
        lock.unlock()
        active?.cancel()
        setState(.stopped)
    }

    private func setState(_ next: State) {
        lock.lock()
        state = next
        let cb = onStateChange
        lock.unlock()
        cb?(next)
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        conn.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { [weak self] data, _, _, err in
            guard let self, let data, err == nil,
                  let text = String(data: data, encoding: .utf8),
                  let line = text.components(separatedBy: "\r\n").first,
                  line.hasPrefix("GET /adaptivedpi.pac ") else {
                let notFound = Data("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".utf8)
                conn.send(content: notFound, completion: .contentProcessed { _ in conn.cancel() })
                return
            }
            self.lock.lock()
            let body = Data(self.pacBody.utf8)
            self.lock.unlock()
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store, no-cache, must-revalidate, max-age=0\r\nPragma: no-cache\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            var resp = Data(header.utf8)
            resp.append(body)
            conn.send(content: resp, completion: .contentProcessed { _ in conn.cancel() })
        }
    }
}
