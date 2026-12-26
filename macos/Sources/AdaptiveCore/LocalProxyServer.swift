import Darwin
import Foundation
import Network

/// SSRF / loop-prevention target guard for the unprivileged local proxy.
/// Parses IPv4/IPv6 with `inet_pton` so uncompressed, IPv4-mapped IPv6,
/// multicast, reserved, and non-canonical numeric tricks cannot bypass checks.
public enum ProxyTargetGuard {
    public static func isIPv6Literal(_ host: String) -> Bool {
        var cleaned = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.hasPrefix("[") && cleaned.hasSuffix("]") {
            cleaned = String(cleaned.dropFirst().dropLast())
        }
        if let zone = cleaned.firstIndex(of: "%") {
            cleaned = String(cleaned[..<zone])
        }
        var addr = in6_addr()
        return cleaned.withCString { inet_pton(AF_INET6, $0, &addr) } == 1
    }

    public static func isBlockedIPv4(_ address: String) -> Bool {
        var addr = in_addr()
        guard address.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else {
            return false
        }
        return isBlockedIPv4Bytes(UInt32(bigEndian: addr.s_addr))
    }

    public static func isBlockedIPv4Bytes(_ ip: UInt32) -> Bool {
        let a = UInt8((ip >> 24) & 0xFF)
        let b = UInt8((ip >> 16) & 0xFF)
        if a == 0 || a == 10 || a == 127 { return true }
        if a == 169 && b == 254 { return true } // link-local / metadata
        if a == 172 && (16...31).contains(b) { return true }
        if a == 192 && b == 168 { return true }
        if a == 100 && (64...127).contains(b) { return true } // CGNAT
        if a >= 224 { return true } // multicast (224/4) & reserved (240/4)
        return false
    }

    public static func isBlockedIPv6Bytes(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return true }
        // :: (unspecified) or ::1 (loopback)
        if bytes[0..<15].allSatisfy({ $0 == 0 }) && (bytes[15] == 0 || bytes[15] == 1) {
            return true
        }
        // IPv4-mapped IPv6 ::ffff:a.b.c.d
        if bytes[0..<10].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF {
            let v4 = (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16) | (UInt32(bytes[14]) << 8) | UInt32(bytes[15])
            return isBlockedIPv4Bytes(v4)
        }
        // fe80::/10 link-local
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return true }
        // fc00::/7 unique local
        if (bytes[0] & 0xFE) == 0xFC { return true }
        // ff00::/8 multicast
        if bytes[0] == 0xFF { return true }
        return false
    }

    private static func isNonCanonicalIPv4(_ lower: String) -> Bool {
        // Reject integer (2130706433), hex (0x7f000001), or octal-prefixed numeric forms.
        let parts = lower.split(separator: ".", omittingEmptySubsequences: false)
        if parts.isEmpty || parts.count > 4 { return false }
        let allNumericLike = parts.allSatisfy { part in
            if part.isEmpty { return false }
            if part.hasPrefix("0x") {
                return part.dropFirst(2).allSatisfy { $0.isHexDigit }
            }
            return part.allSatisfy { $0.isNumber }
        }
        if !allNumericLike { return false }
        if parts.count < 4 { return true }
        return parts.contains { $0.hasPrefix("0x") || ($0.count > 1 && $0.hasPrefix("0")) }
    }

    public static func isBlockedHost(_ host: String, allowLoopbackForTests: Bool) -> Bool {
        var lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while lower.hasSuffix(".") { lower.removeLast() }
        if lower.isEmpty { return true }

        if allowLoopbackForTests && (lower == "127.0.0.1" || lower == "localhost" || lower == "::1" || lower == "0:0:0:0:0:0:0:1") {
            return false
        }
        if lower == "localhost" || lower.hasSuffix(".local") {
            return true
        }
        if isNonCanonicalIPv4(lower) {
            return true
        }
        var v4 = in_addr()
        if lower.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return isBlockedIPv4Bytes(UInt32(bigEndian: v4.s_addr))
        }
        var v6 = in6_addr()
        if lower.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            let bytes = withUnsafeBytes(of: v6) { Array($0) }
            return isBlockedIPv6Bytes(bytes)
        }
        return false
    }

    /// Resolve hostname and verify every returned address passes SSRF checks.
    /// Returns one validated numeric IP literal to connect to (prevents DNS rebinding).
    public static func resolveValidatedAddress(
        host: String,
        port: UInt16,
        allowLoopbackForTests: Bool
    ) -> String? {
        if isBlockedHost(host, allowLoopbackForTests: allowLoopbackForTests) {
            return nil
        }
        // Already a literal IPv4/IPv6 address that passed `isBlockedHost`.
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 { return host }
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 { return host }

        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, String(port), &hints, &result)
        guard status == 0, let head = result else { return nil }
        defer { freeaddrinfo(head) }

        var firstIPv4: String?
        var firstIPv6: String?
        var cursor: UnsafeMutablePointer<addrinfo>? = head
        while let current = cursor {
            defer { cursor = current.pointee.ai_next }
            guard let sa = current.pointee.ai_addr else { continue }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            switch Int32(sa.pointee.sa_family) {
            case AF_INET:
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let hostOrder = UInt32(bigEndian: sin.sin_addr.s_addr)
                if isBlockedIPv4Bytes(hostOrder) {
                    if !(allowLoopbackForTests && (hostOrder >> 24) == 127) { return nil }
                }
                var copy = sin.sin_addr
                if inet_ntop(AF_INET, &copy, &buf, socklen_t(buf.count)) != nil, firstIPv4 == nil {
                    firstIPv4 = buf.withUnsafeBufferPointer {
                        $0.baseAddress.map { String(cString: $0) }
                    }
                }
            case AF_INET6:
                let sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                let bytes = withUnsafeBytes(of: sin6.sin6_addr) { Array($0) }
                if isBlockedIPv6Bytes(bytes) {
                    let isLoopback = bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1
                    if !(allowLoopbackForTests && isLoopback) { return nil }
                }
                var copy = sin6.sin6_addr
                if inet_ntop(AF_INET6, &copy, &buf, socklen_t(buf.count)) != nil, firstIPv6 == nil {
                    firstIPv6 = buf.withUnsafeBufferPointer {
                        $0.baseAddress.map { String(cString: $0) }
                    }
                }
            default:
                continue
            }
        }
        return firstIPv4 ?? firstIPv6
    }
}

/// Parsed request target from either HTTP CONNECT or SOCKS5.
public struct ProxyTarget: Sendable, Equatable {
    public let host: String
    public let port: UInt16
    public let protocolKind: String
}

/// Pure, unit-testable parsers for HTTP CONNECT and SOCKS5 handshakes.
public enum ProxyProtocolParser {
    public static let maxHeaderBytes = 8_192

    public static func parseHTTPConnect(_ data: Data) -> ProxyTarget? {
        guard data.count <= maxHeaderBytes,
              let text = String(data: data, encoding: .utf8),
              let firstLine = text.components(separatedBy: "\r\n").first else {
            return nil
        }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2, parts[0] == "CONNECT" else { return nil }
        let target = String(parts[1])
        return splitHostPort(target, protocolKind: "http_connect")
    }

    public static func parseSOCKS5ConnectRequest(_ data: Data) -> ProxyTarget? {
        parseSOCKS5ConnectRequestWithLength(data)?.target
    }

    public static func parseSOCKS5ConnectRequestWithLength(_ data: Data) -> (target: ProxyTarget, consumed: Int)? {
        // VER=5, CMD=1(CONNECT), RSV=0, ATYP=...
        let bytes = Array(data)
        guard bytes.count >= 7, bytes[0] == 5, bytes[1] == 1, bytes[2] == 0 else {
            return nil
        }
        let atyp = bytes[3]
        switch atyp {
        case 1: // IPv4 (4 bytes) + port (2 bytes)
            guard bytes.count >= 10 else { return nil }
            let host = "\(bytes[4]).\(bytes[5]).\(bytes[6]).\(bytes[7])"
            let port = (UInt16(bytes[8]) << 8) | UInt16(bytes[9])
            guard port > 0 else { return nil }
            return (ProxyTarget(host: host, port: port, protocolKind: "socks5"), 10)
        case 3: // Domain (1 len byte + domain + 2 port bytes)
            let len = Int(bytes[4])
            let consumed = 5 + len + 2
            guard len > 0, len <= 253, bytes.count >= consumed else { return nil }
            guard let host = String(bytes: bytes[5..<(5 + len)], encoding: .utf8), !host.isEmpty else {
                return nil
            }
            let portOffset = 5 + len
            let port = (UInt16(bytes[portOffset]) << 8) | UInt16(bytes[portOffset + 1])
            guard port > 0 else { return nil }
            return (ProxyTarget(host: host, port: port, protocolKind: "socks5"), consumed)
        case 4: // IPv6 (16 bytes) + port (2 bytes)
            guard bytes.count >= 22 else { return nil }
            var addr = in6_addr()
            bytes[4..<20].withUnsafeBytes { raw in
                withUnsafeMutableBytes(of: &addr) { dst in
                    dst.copyMemory(from: raw)
                }
            }
            var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(buf.count)) != nil else { return nil }
            let host = buf.withUnsafeBufferPointer { $0.baseAddress.map { String(cString: $0) } } ?? ""
            let port = (UInt16(bytes[20]) << 8) | UInt16(bytes[21])
            guard !host.isEmpty, port > 0 else { return nil }
            return (ProxyTarget(host: host, port: port, protocolKind: "socks5"), 22)
        default:
            return nil
        }
    }

    private static func splitHostPort(_ raw: String, protocolKind: String) -> ProxyTarget? {
        if raw.hasPrefix("[") {
            guard let close = raw.firstIndex(of: "]"),
                  raw.index(after: close) < raw.endIndex,
                  raw[raw.index(after: close)] == ":" else { return nil }
            let host = String(raw[raw.index(after: raw.startIndex)..<close])
            let portText = String(raw[raw.index(close, offsetBy: 2)...])
            guard !host.isEmpty, let port = UInt16(portText), port > 0 else { return nil }
            return ProxyTarget(host: host, port: port, protocolKind: protocolKind)
        }
        guard let colon = raw.lastIndex(of: ":") else { return nil }
        let host = String(raw[..<colon])
        let portText = String(raw[raw.index(after: colon)...])
        guard !host.isEmpty, !host.contains(" "), let port = UInt16(portText), port > 0 else { return nil }
        return ProxyTarget(host: host, port: port, protocolKind: protocolKind)
    }
}

/// Unprivileged, loopback-only (`127.0.0.1`) HTTP CONNECT & SOCKS5 opt-in proxy.
/// Never modifies system proxy settings, DNS, or routing tables.
public final class LocalProxyServer: @unchecked Sendable {
    public struct Config: Sendable {
        public let port: UInt16
        public let maxConcurrentFlows: Int
        public let allowLoopbackTargetsForTests: Bool
        public let chunkBytes: Int
        public let connectTimeoutSeconds: TimeInterval
        public let idleTimeoutSeconds: TimeInterval
        public let strategy: MacFlowStrategy
        public let splitDelayMS: UInt64

        public init(
            port: UInt16 = 10808,
            maxConcurrentFlows: Int = 64,
            allowLoopbackTargetsForTests: Bool = false,
            chunkBytes: Int = 16_384,
            connectTimeoutSeconds: TimeInterval = 5.0,
            idleTimeoutSeconds: TimeInterval = 30.0,
            strategy: MacFlowStrategy = .direct,
            splitDelayMS: UInt64 = 5
        ) {
            self.port = port
            self.maxConcurrentFlows = max(1, min(maxConcurrentFlows, 1024))
            self.allowLoopbackTargetsForTests = allowLoopbackTargetsForTests
            self.chunkBytes = max(1024, min(chunkBytes, 65_536))
            self.connectTimeoutSeconds = max(0.5, min(connectTimeoutSeconds, 30.0))
            self.idleTimeoutSeconds = max(1.0, min(idleTimeoutSeconds, 300.0))
            self.strategy = strategy
            self.splitDelayMS = min(splitDelayMS, 100)
        }
    }

    public enum State: Equatable, Sendable {
        case stopped
        case starting
        case listening(port: UInt16)
        case failed(String)
    }

    private let config: Config
    private let queue = DispatchQueue(label: "com.adaptivedpi.mac.local-proxy")
    private let dnsQueue = DispatchQueue(label: "com.adaptivedpi.mac.local-proxy.dns", attributes: .concurrent)
    private let dohResolver = DoHResolver()
    private let lock = NSLock()
    private var listener: NWListener?
    private var tier1ForwardPort: UInt16?
    private var activeConnections: Int = 0
    private var state: State = .stopped
    private let evaluatePolicy: @Sendable (String) -> RustPolicy.Reason
    private let selectStrategy: (@Sendable (String) -> MacFlowStrategy)?
    private let onBytes: @Sendable (UInt64, UInt64) -> Void
    private let onOutcome: @Sendable (FlowOutcome) -> Void
    private let onDomainOutcome: (@Sendable (String, MacFlowStrategy, FlowOutcome) -> Void)?
    private let onStateChange: (@Sendable (State) -> Void)?

    public init(
        config: Config = Config(),
        evaluatePolicy: @escaping @Sendable (String) -> RustPolicy.Reason,
        selectStrategy: (@Sendable (String) -> MacFlowStrategy)? = nil,
        onBytes: @escaping @Sendable (UInt64, UInt64) -> Void = { _, _ in },
        onOutcome: @escaping @Sendable (FlowOutcome) -> Void = { _ in },
        onDomainOutcome: (@Sendable (String, MacFlowStrategy, FlowOutcome) -> Void)? = nil,
        onStateChange: (@Sendable (State) -> Void)? = nil
    ) {
        self.config = config
        self.evaluatePolicy = evaluatePolicy
        self.selectStrategy = selectStrategy
        self.onBytes = onBytes
        self.onOutcome = onOutcome
        self.onDomainOutcome = onDomainOutcome
        self.onStateChange = onStateChange
    }

    public var currentState: State {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    public var boundPort: UInt16? {
        if case .listening(let port) = currentState { return port }
        return nil
    }

    public func setTier1ForwardPort(_ port: UInt16?) {
        lock.lock()
        tier1ForwardPort = port
        lock.unlock()
    }

    private func currentTier1ForwardPort() -> UInt16? {
        lock.lock()
        defer { lock.unlock() }
        return tier1ForwardPort
    }

    public func start() throws {
        guard let nwPort = NWEndpoint.Port(rawValue: config.port) else {
            throw NSError(domain: "LocalProxyServer", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid port"])
        }
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        let parameters = NWParameters(tls: nil, tcp: tcpOptions)
        parameters.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: nwPort)
        parameters.allowLocalEndpointReuse = true

        let newListener = try NWListener(using: parameters)
        updateState(.starting)

        newListener.stateUpdateHandler = { [weak self, weak newListener] newState in
            guard let self else { return }
            switch newState {
            case .ready:
                let actualPort = newListener?.port?.rawValue ?? self.config.port
                self.updateState(.listening(port: actualPort))
            case .failed(let error):
                self.updateState(.failed(error.localizedDescription))
                self.stop()
            case .cancelled:
                self.updateState(.stopped)
            default:
                break
            }
        }
        newListener.newConnectionHandler = { [weak self] connection in
            self?.handleClient(connection)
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
        updateState(.stopped)
    }

    private func updateState(_ next: State) {
        lock.lock()
        state = next
        let cb = onStateChange
        lock.unlock()
        cb?(next)
    }

    private func acquireSlot() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard activeConnections < config.maxConcurrentFlows else { return false }
        activeConnections += 1
        return true
    }

    private func releaseSlot() {
        lock.lock()
        activeConnections = max(0, activeConnections - 1)
        lock.unlock()
    }

    private func handleClient(_ client: NWConnection) {
        guard acquireSlot() else {
            client.cancel()
            onOutcome(.cancelled)
            return
        }
        let handshakeGuard = OnceFlag()
        let handshakeTimer = TimeoutHandle(queue: queue, after: config.connectTimeoutSeconds) { [weak self] in
            if handshakeGuard.fire() {
                client.cancel()
                self?.releaseSlot()
                self?.onOutcome(.transportFailure)
            }
        }
        client.start(queue: queue)
        client.receive(minimumIncompleteLength: 1, maximumLength: ProxyProtocolParser.maxHeaderBytes) { [weak self] data, _, isComplete, error in
            handshakeTimer.cancel()
            guard handshakeGuard.fire() else { return }
            guard let self else {
                client.cancel()
                return
            }
            guard let data, !data.isEmpty, error == nil else {
                self.releaseSlot()
                client.cancel()
                self.onOutcome(isComplete ? .cancelled : .transportFailure)
                return
            }
            let firstByte = data[data.startIndex]
            if firstByte == 5 {
                self.handleSOCKS5Greeting(client, initial: data)
            } else {
                self.handleHTTPConnect(client, initial: data)
            }
        }
    }

    private func handleHTTPConnect(_ client: NWConnection, initial: Data) {
        guard let target = ProxyProtocolParser.parseHTTPConnect(initial) else {
            sendAndClose(client, data: Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), outcome: .cancelled)
            return
        }
        let reason = evaluatePolicy(target.host)
        if reason == .invalid {
            sendAndClose(client, data: Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8), outcome: .cancelled)
            return
        }
        let shouldBypass = (reason == .unsupported)
        let allowLoopback = config.allowLoopbackTargetsForTests
        let fallbackToDirect: @Sendable () -> Void = { [weak self] in
            guard let self else {
                client.cancel()
                return
            }
            self.dnsQueue.async { [weak self] in
                guard let self else {
                    client.cancel()
                    return
                }
                let resolvedIP: String?
                if DoHResolver.isDNSPinnedHost(target.host),
                   let pinnedIP = self.dohResolver.resolvePinnedIPv4(for: target.host) {
                    resolvedIP = pinnedIP
                } else {
                    resolvedIP = ProxyTargetGuard.resolveValidatedAddress(
                        host: target.host,
                        port: target.port,
                        allowLoopbackForTests: allowLoopback
                    )
                }
                self.queue.async { [weak self] in
                    guard let self else {
                        client.cancel()
                        return
                    }
                    guard let resolvedIP else {
                        self.sendAndClose(client, data: Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8), outcome: .cancelled)
                        return
                    }
                    let chosenStrategy = shouldBypass
                        ? (self.selectStrategy?(target.host) ?? self.config.strategy)
                        : .direct
                    self.connectUpstream(client: client, host: target.host, resolvedHost: resolvedIP, port: target.port, strategy: chosenStrategy) { [weak self] outbound in
                        guard let self else {
                            outbound.cancel()
                            client.cancel()
                            return
                        }
                        let ok = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                        client.send(content: ok, completion: .contentProcessed { error in
                            if error != nil {
                                outbound.cancel()
                                client.cancel()
                                self.releaseSlot()
                                self.onOutcome(.transportFailure)
                                self.onDomainOutcome?(target.host, chosenStrategy, .transportFailure)
                                return
                            }
                            self.startBidirectionalRelay(client: client, outbound: outbound, host: target.host, strategy: chosenStrategy)
                        })
                    }
                }
            }
        }
        if shouldBypass,
           let t1Port = currentTier1ForwardPort(),
           !ProxyTargetGuard.isIPv6Literal(target.host),
           !ProxyTargetGuard.isBlockedHost(target.host, allowLoopbackForTests: allowLoopback) {
            connectViaTier1Proxy(
                client: client,
                host: target.host,
                port: target.port,
                tier1Port: t1Port,
                onReady: { [weak self] outbound in
                    guard let self else {
                        outbound.cancel()
                        client.cancel()
                        return
                    }
                    let ok = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                    client.send(content: ok, completion: .contentProcessed { [weak self] error in
                        guard let self else {
                            outbound.cancel()
                            client.cancel()
                            return
                        }
                        if error != nil {
                            outbound.cancel()
                            client.cancel()
                            self.releaseSlot()
                            self.onOutcome(.transportFailure)
                            self.onDomainOutcome?(target.host, .direct, .transportFailure)
                            return
                        }
                        self.startBidirectionalRelay(client: client, outbound: outbound, host: target.host, strategy: .direct)
                    })
                },
                onFallback: fallbackToDirect
            )
            return
        }
        fallbackToDirect()
    }

    private func handleSOCKS5Greeting(_ client: NWConnection, initial: Data) {
        let bytes = Array(initial)
        guard bytes.count >= 3, bytes[0] == 5 else {
            releaseSlot()
            client.cancel()
            onOutcome(.cancelled)
            return
        }
        let nMethods = Int(bytes[1])
        let consumed = 2 + nMethods
        guard bytes.count >= consumed, bytes[2..<consumed].contains(0x00) else {
            sendAndClose(client, data: Data([0x05, 0xFF]), outcome: .cancelled)
            return
        }
        let trailing = bytes.count > consumed ? Data(bytes[consumed...]) : Data()
        client.send(content: Data([0x05, 0x00]), completion: .contentProcessed { [weak self] error in
            guard let self, error == nil else {
                self?.releaseSlot()
                client.cancel()
                self?.onOutcome(.transportFailure)
                return
            }
            if !trailing.isEmpty && ProxyProtocolParser.parseSOCKS5ConnectRequestWithLength(trailing) != nil {
                self.handleSOCKS5ConnectRequest(client, request: trailing)
                return
            }
            let reqGuard = OnceFlag()
            let reqTimer = TimeoutHandle(queue: self.queue, after: self.config.connectTimeoutSeconds) { [weak self] in
                if reqGuard.fire() {
                    client.cancel()
                    self?.releaseSlot()
                    self?.onOutcome(.transportFailure)
                }
            }
            if !trailing.isEmpty {
                client.receive(minimumIncompleteLength: 1, maximumLength: 512) { [weak self] more, _, _, err in
                    reqTimer.cancel()
                    guard reqGuard.fire() else { return }
                    guard let self, let more, err == nil else {
                        self?.sendAndClose(client, data: Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), outcome: .cancelled)
                        return
                    }
                    var combined = trailing
                    combined.append(more)
                    self.handleSOCKS5ConnectRequest(client, request: combined)
                }
            } else {
                client.receive(minimumIncompleteLength: 7, maximumLength: 512) { [weak self] req, _, _, err in
                    reqTimer.cancel()
                    guard reqGuard.fire() else { return }
                    guard let self, let req, err == nil else {
                        self?.sendAndClose(client, data: Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), outcome: .cancelled)
                        return
                    }
                    self.handleSOCKS5ConnectRequest(client, request: req)
                }
            }
        })
    }

    private func handleSOCKS5ConnectRequest(_ client: NWConnection, request: Data) {
        guard let parsed = ProxyProtocolParser.parseSOCKS5ConnectRequestWithLength(request) else {
            sendAndClose(client, data: Data([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), outcome: .cancelled)
            return
        }
        let target = parsed.target
        let reason = evaluatePolicy(target.host)
        if reason == .invalid {
            sendAndClose(client, data: Data([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), outcome: .cancelled)
            return
        }
        let shouldBypass = (reason == .unsupported)
        let earlyPayload: Data
        if request.count > parsed.consumed {
            let start = request.index(request.startIndex, offsetBy: parsed.consumed)
            earlyPayload = Data(request[start...])
        } else {
            earlyPayload = Data()
        }
        let allowLoopback = config.allowLoopbackTargetsForTests
        let fallbackToDirect: @Sendable () -> Void = { [weak self] in
            guard let self else {
                client.cancel()
                return
            }
            self.dnsQueue.async { [weak self] in
                guard let self else {
                    client.cancel()
                    return
                }
                let resolvedIP: String?
                if DoHResolver.isDNSPinnedHost(target.host),
                   let pinnedIP = self.dohResolver.resolvePinnedIPv4(for: target.host) {
                    resolvedIP = pinnedIP
                } else {
                    resolvedIP = ProxyTargetGuard.resolveValidatedAddress(
                        host: target.host,
                        port: target.port,
                        allowLoopbackForTests: allowLoopback
                    )
                }
                self.queue.async { [weak self] in
                    guard let self else {
                        client.cancel()
                        return
                    }
                    guard let resolvedIP else {
                        self.sendAndClose(client, data: Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]), outcome: .cancelled)
                        return
                    }
                    let chosenStrategy = shouldBypass
                        ? (self.selectStrategy?(target.host) ?? self.config.strategy)
                        : .direct
                    self.connectUpstream(client: client, host: target.host, resolvedHost: resolvedIP, port: target.port, strategy: chosenStrategy) { [weak self] outbound in
                        guard let self else {
                            outbound.cancel()
                            client.cancel()
                            return
                        }
                        let reply = Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        client.send(content: reply, completion: .contentProcessed { sendErr in
                            if sendErr != nil {
                                outbound.cancel()
                                client.cancel()
                                self.releaseSlot()
                                self.onOutcome(.transportFailure)
                                self.onDomainOutcome?(target.host, chosenStrategy, .transportFailure)
                                return
                            }
                            self.startBidirectionalRelay(
                                client: client,
                                outbound: outbound,
                                host: target.host,
                                strategy: chosenStrategy,
                                initialUpstreamData: earlyPayload
                            )
                        })
                    }
                }
            }
        }
        if shouldBypass,
           let t1Port = currentTier1ForwardPort(),
           !ProxyTargetGuard.isIPv6Literal(target.host),
           !ProxyTargetGuard.isBlockedHost(target.host, allowLoopbackForTests: allowLoopback) {
            connectViaTier1Proxy(
                client: client,
                host: target.host,
                port: target.port,
                tier1Port: t1Port,
                onReady: { [weak self] outbound in
                    guard let self else {
                        outbound.cancel()
                        client.cancel()
                        return
                    }
                    let reply = Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    client.send(content: reply, completion: .contentProcessed { [weak self] sendErr in
                        guard let self else {
                            outbound.cancel()
                            client.cancel()
                            return
                        }
                        if sendErr != nil {
                            outbound.cancel()
                            client.cancel()
                            self.releaseSlot()
                            self.onOutcome(.transportFailure)
                            self.onDomainOutcome?(target.host, .direct, .transportFailure)
                            return
                        }
                        self.startBidirectionalRelay(
                            client: client,
                            outbound: outbound,
                            host: target.host,
                            strategy: .direct,
                            initialUpstreamData: earlyPayload
                        )
                    })
                },
                onFallback: fallbackToDirect
            )
            return
        }
        fallbackToDirect()
    }

    private func connectViaTier1Proxy(
        client _: NWConnection,
        host: String,
        port: UInt16,
        tier1Port: UInt16,
        onReady: @escaping @Sendable (NWConnection) -> Void,
        onFallback: @escaping @Sendable () -> Void
    ) {
        let openConnection: @Sendable (String?) -> Void = { [weak self] hintIP in
            guard let self, let nwPort = NWEndpoint.Port(rawValue: tier1Port) else {
                onFallback()
                return
            }
            let tcpOptions = NWProtocolTCP.Options()
            tcpOptions.noDelay = true
            let params = NWParameters(tls: nil, tcp: tcpOptions)
            let outbound = NWConnection(host: NWEndpoint.Host("127.0.0.1"), port: nwPort, using: params)
            let doneOnce = OnceFlag()
            let requestSentOnce = OnceFlag()
            let connectTimer = TimeoutHandle(queue: self.queue, after: 2.0) {
                if doneOnce.fire() {
                    outbound.cancel()
                    onFallback()
                }
            }
            outbound.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    guard requestSentOnce.fire() else { return }
                    var requestText = "CONNECT \(host):\(port) HTTP/1.1\r\nHost: \(host):\(port)\r\n"
                    if let hintIP {
                        requestText += "X-AdaptiveDPI-Resolved-IP: \(hintIP)\r\n"
                    }
                    requestText += "\r\n"
                    let request = Data(requestText.utf8)
                    outbound.send(content: request, completion: .contentProcessed { sendErr in
                        if sendErr != nil {
                            if doneOnce.fire() {
                                connectTimer.cancel()
                                outbound.cancel()
                                onFallback()
                            }
                            return
                        }
                        outbound.receive(minimumIncompleteLength: 1, maximumLength: 1_024) { data, _, _, recvErr in
                            guard doneOnce.fire() else { return }
                            connectTimer.cancel()
                            guard recvErr == nil,
                                  let data,
                                  !data.isEmpty,
                                  let text = String(data: data, encoding: .utf8),
                                  let firstLine = text.components(separatedBy: "\r\n").first,
                                  firstLine.contains(" 200 ") else {
                                outbound.cancel()
                                onFallback()
                                return
                            }
                            onReady(outbound)
                        }
                    })
                case .failed:
                    if doneOnce.fire() {
                        connectTimer.cancel()
                        outbound.cancel()
                        onFallback()
                    }
                case .cancelled:
                    if doneOnce.fire() {
                        connectTimer.cancel()
                        onFallback()
                    }
                default:
                    break
                }
            }
            outbound.start(queue: self.queue)
        }

        if DoHResolver.isDNSPinnedHost(host) {
            dnsQueue.async { [weak self] in
                guard let self else {
                    onFallback()
                    return
                }
                let hintIP = self.dohResolver.resolvePinnedIPv4(for: host)
                self.queue.async {
                    openConnection(hintIP)
                }
            }
        } else {
            openConnection(nil)
        }
    }

    private func connectUpstream(
        client: NWConnection,
        host: String,
        resolvedHost: String,
        port rawPort: UInt16,
        strategy chosenStrategy: MacFlowStrategy,
        onReady: @escaping @Sendable (NWConnection) -> Void
    ) {
        guard let port = NWEndpoint.Port(rawValue: rawPort) else {
            releaseSlot()
            client.cancel()
            onOutcome(.cancelled)
            onDomainOutcome?(host, chosenStrategy, .cancelled)
            return
        }
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOptions)
        let outbound = NWConnection(host: NWEndpoint.Host(resolvedHost), port: port, using: params)
        let readyOnce = OnceFlag()
        let connectTimer = TimeoutHandle(queue: queue, after: config.connectTimeoutSeconds) { [weak self] in
            if readyOnce.fire() {
                outbound.cancel()
                client.cancel()
                self?.releaseSlot()
                self?.onOutcome(.transportFailure)
                self?.onDomainOutcome?(host, chosenStrategy, .transportFailure)
            }
        }
        outbound.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                connectTimer.cancel()
                if readyOnce.fire() {
                    onReady(outbound)
                }
            case .failed:
                connectTimer.cancel()
                if readyOnce.fire() {
                    self?.releaseSlot()
                    client.cancel()
                    outbound.cancel()
                    self?.onOutcome(.transportFailure)
                    self?.onDomainOutcome?(host, chosenStrategy, .transportFailure)
                }
            case .cancelled:
                connectTimer.cancel()
                if readyOnce.fire() {
                    self?.releaseSlot()
                    client.cancel()
                    self?.onOutcome(.cancelled)
                    self?.onDomainOutcome?(host, chosenStrategy, .cancelled)
                }
            default:
                break
            }
        }
        outbound.start(queue: queue)
    }

    private func startBidirectionalRelay(
        client: NWConnection,
        outbound: NWConnection,
        host: String,
        strategy chosenStrategy: MacFlowStrategy,
        initialUpstreamData: Data = Data()
    ) {
        let tracker = RelayTracker(
            queue: queue,
            chunkBytes: config.chunkBytes,
            idleTimeoutSeconds: config.idleTimeoutSeconds,
            strategy: chosenStrategy,
            splitDelayMS: config.splitDelayMS,
            onBytes: onBytes,
            onFinish: { [weak self] outcome in
                self?.releaseSlot()
                self?.onOutcome(outcome)
                self?.onDomainOutcome?(host, chosenStrategy, outcome)
            }
        )
        tracker.scheduleIdleCheck(source: client, destination: outbound)
        if !initialUpstreamData.isEmpty {
            tracker.sendInitialUpstream(initialUpstreamData, from: client, to: outbound)
        } else {
            tracker.pump(from: client, to: outbound, upstream: true)
        }
        tracker.pump(from: outbound, to: client, upstream: false)
    }

    private func sendAndClose(_ client: NWConnection, data: Data, outcome: FlowOutcome) {
        client.send(content: data, completion: .contentProcessed { [weak self] _ in
            client.cancel()
            self?.releaseSlot()
            self?.onOutcome(outcome)
        })
    }
}

private final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func fire() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}

private final class TimeoutHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var item: DispatchWorkItem?

    init(queue: DispatchQueue, after seconds: TimeInterval, block: @escaping @Sendable () -> Void) {
        let work = DispatchWorkItem(block: block)
        item = work
        queue.asyncAfter(deadline: .now() + seconds, execute: work)
    }

    func cancel() {
        lock.lock()
        let work = item
        item = nil
        lock.unlock()
        work?.cancel()
    }
}

private final class RelayTracker: @unchecked Sendable {
    private let lock = NSLock()
    private var upstreamDone = false
    private var downstreamDone = false
    private var sawDownstreamData = false
    private var finished = false
    private var firstUpstreamChunk = true
    private var lastActivity = DispatchTime.now().uptimeNanoseconds
    private let queue: DispatchQueue
    private let chunkBytes: Int
    private let idleTimeoutNS: UInt64
    private let strategy: MacFlowStrategy
    private let splitDelayMS: UInt64
    private let onBytes: @Sendable (UInt64, UInt64) -> Void
    private let onFinish: @Sendable (FlowOutcome) -> Void

    init(
        queue: DispatchQueue,
        chunkBytes: Int,
        idleTimeoutSeconds: TimeInterval,
        strategy: MacFlowStrategy,
        splitDelayMS: UInt64,
        onBytes: @escaping @Sendable (UInt64, UInt64) -> Void,
        onFinish: @escaping @Sendable (FlowOutcome) -> Void
    ) {
        self.queue = queue
        self.chunkBytes = chunkBytes
        self.idleTimeoutNS = UInt64(idleTimeoutSeconds * 1_000_000_000)
        self.strategy = strategy
        self.splitDelayMS = splitDelayMS
        self.onBytes = onBytes
        self.onFinish = onFinish
    }

    func scheduleIdleCheck(source: NWConnection, destination: NWConnection) {
        queue.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            guard let self else { return }
            let now = DispatchTime.now().uptimeNanoseconds
            var expired = false
            var done = false
            self.lock.lock()
            done = self.finished
            if !done && now >= self.lastActivity && now - self.lastActivity >= self.idleTimeoutNS {
                expired = true
            }
            self.lock.unlock()
            if expired {
                self.abort(source, destination, outcome: .transportFailure)
            } else if !done {
                self.scheduleIdleCheck(source: source, destination: destination)
            }
        }
    }

    private func isFinished() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return finished
    }

    private func touch() {
        lock.lock()
        lastActivity = DispatchTime.now().uptimeNanoseconds
        lock.unlock()
    }

    func sendInitialUpstream(_ data: Data, from source: NWConnection, to destination: NWConnection) {
        sendUpstreamData(data, from: source, to: destination, isComplete: false)
    }

    private func sendUpstreamData(_ data: Data, from source: NWConnection, to destination: NWConnection, isComplete: Bool) {
        touch()
        onBytes(UInt64(data.count), 0)
        if firstUpstreamChunk && strategy != .direct {
            firstUpstreamChunk = false
            let pair: (Data, Data)?
            switch strategy {
            case .tlsRecMidSLD, .tlsRecSNIExt:
                pair = RustPolicy.transformClientHello(mode: strategy, data: data)
            case .clientHelloSplit:
                if data.count >= 6 && data[data.startIndex] == 0x16 && data[data.index(after: data.startIndex)] == 0x03 {
                    pair = (data.prefix(1), data.dropFirst(1))
                } else {
                    pair = nil
                }
            case .direct:
                pair = nil
            }
            if let (part1, part2) = pair {
                destination.send(content: part1, contentContext: .defaultMessage, isComplete: false, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        self.abort(source, destination, outcome: .transportFailure)
                        return
                    }
                    let delay = DispatchTimeInterval.milliseconds(Int(self.splitDelayMS))
                    self.queue.asyncAfter(deadline: .now() + delay) {
                        guard !self.isFinished() else { return }
                        destination.send(
                            content: part2,
                            contentContext: isComplete ? .finalMessage : .defaultMessage,
                            isComplete: isComplete,
                            completion: .contentProcessed { sendErr2 in
                                if sendErr2 != nil {
                                    self.abort(source, destination, outcome: .transportFailure)
                                    return
                                }
                                self.touch()
                                if isComplete {
                                    self.markHalfClosed(source, destination, upstream: true)
                                } else {
                                    self.pump(from: source, to: destination, upstream: true)
                                }
                            }
                        )
                    }
                })
                return
            }
        } else {
            firstUpstreamChunk = false
        }
        destination.send(
            content: data,
            contentContext: isComplete ? .finalMessage : .defaultMessage,
            isComplete: isComplete,
            completion: .contentProcessed { sendError in
                if sendError != nil {
                    self.abort(source, destination, outcome: .transportFailure)
                    return
                }
                self.touch()
                if isComplete {
                    self.markHalfClosed(source, destination, upstream: true)
                } else {
                    self.pump(from: source, to: destination, upstream: true)
                }
            }
        )
    }

    func pump(from source: NWConnection, to destination: NWConnection, upstream: Bool) {
        // Capture `self` strongly so RelayTracker lives until active I/O completes.
        source.receive(minimumIncompleteLength: 1, maximumLength: chunkBytes) { data, _, isComplete, error in
            if error != nil {
                self.abort(source, destination, outcome: .transportFailure)
                return
            }
            if let data, !data.isEmpty {
                if upstream {
                    self.sendUpstreamData(data, from: source, to: destination, isComplete: isComplete)
                    return
                }
                self.touch()
                let count = UInt64(data.count)
                self.lock.lock()
                self.sawDownstreamData = true
                self.lock.unlock()
                self.onBytes(0, count)
                destination.send(
                    content: data,
                    contentContext: isComplete ? .finalMessage : .defaultMessage,
                    isComplete: isComplete,
                    completion: .contentProcessed { sendError in
                        if sendError != nil {
                            self.abort(source, destination, outcome: .transportFailure)
                            return
                        }
                        self.touch()
                        if isComplete {
                            self.markHalfClosed(source, destination, upstream: upstream)
                        } else {
                            self.pump(from: source, to: destination, upstream: upstream)
                        }
                    }
                )
            } else if isComplete {
                destination.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                    self.markHalfClosed(source, destination, upstream: upstream)
                })
            } else {
                // Empty non-final delivery: keep pumping so the flow slot never leaks.
                self.pump(from: source, to: destination, upstream: upstream)
            }
        }
    }

    private func markHalfClosed(_ source: NWConnection, _ destination: NWConnection, upstream: Bool) {
        var complete = false
        var outcome: FlowOutcome = .success
        lock.lock()
        if upstream { upstreamDone = true } else { downstreamDone = true }
        if !finished && upstreamDone && downstreamDone {
            finished = true
            complete = true
            outcome = sawDownstreamData ? .success : .transportFailure
        }
        lock.unlock()
        if complete {
            source.cancel()
            destination.cancel()
            onFinish(outcome)
        }
    }

    private func abort(_ source: NWConnection, _ destination: NWConnection, outcome: FlowOutcome) {
        var shouldFinish = false
        lock.lock()
        if !finished {
            finished = true
            shouldFinish = true
        }
        lock.unlock()
        if shouldFinish {
            source.cancel()
            destination.cancel()
            onFinish(outcome)
        }
    }
}
