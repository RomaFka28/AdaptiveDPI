import Foundation
import Network
import XCTest
@testable import AdaptiveCore

final class LocalProxyLoopbackTests: XCTestCase {
    private let queue = DispatchQueue(label: "com.adaptivedpi.mac.proxy-tests")

    private final class EchoServer: @unchecked Sendable {
        let listener: NWListener
        let port: UInt16
        private let queue: DispatchQueue

        init(queue: DispatchQueue) throws {
            self.queue = queue
            let params = NWParameters.tcp
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: .any)
            params.allowLocalEndpointReuse = true
            let listener = try NWListener(using: params)
            let ready = DispatchSemaphore(value: 0)
            final class ErrBox: @unchecked Sendable { var error: Error? }
            let errBox = ErrBox()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready: ready.signal()
                case .failed(let err):
                    errBox.error = err
                    ready.signal()
                default: break
                }
            }
            listener.newConnectionHandler = { conn in
                conn.start(queue: queue)
                Self.echoPump(conn)
            }
            listener.start(queue: queue)
            guard ready.wait(timeout: .now() + 5) == .success else {
                listener.cancel()
                throw NSError(domain: "EchoServer", code: 1, userInfo: [NSLocalizedDescriptionKey: "timeout"])
            }
            if let listenError = errBox.error { throw listenError }
            guard let bound = listener.port?.rawValue else {
                listener.cancel()
                throw NSError(domain: "EchoServer", code: 2, userInfo: [NSLocalizedDescriptionKey: "no port"])
            }
            self.listener = listener
            self.port = bound
        }

        private static func echoPump(_ conn: NWConnection) {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, isComplete, error in
                if error != nil {
                    conn.cancel()
                    return
                }
                if let data, !data.isEmpty {
                    conn.send(
                        content: data,
                        contentContext: isComplete ? .finalMessage : .defaultMessage,
                        isComplete: isComplete,
                        completion: .contentProcessed { sendErr in
                            if sendErr != nil || isComplete {
                                conn.cancel()
                            } else {
                                echoPump(conn)
                            }
                        }
                    )
                } else if isComplete {
                    conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                        conn.cancel()
                    })
                }
            }
        }

        func stop() {
            listener.cancel()
        }
    }

    private func startProxy(
        allowLoopback: Bool,
        evaluatePolicy: @escaping @Sendable (String) -> RustPolicy.Reason = { _ in .direct },
        onBytes: @escaping @Sendable (UInt64, UInt64) -> Void = { _, _ in },
        onOutcome: @escaping @Sendable (FlowOutcome) -> Void = { _ in }
    ) throws -> (LocalProxyServer, UInt16) {
        let ready = DispatchSemaphore(value: 0)
        final class PortBox: @unchecked Sendable {
            let lock = NSLock()
            var port: UInt16?
            var error: String?
            var signaled = false
            func finish(port: UInt16? = nil, error: String? = nil, sem: DispatchSemaphore) {
                lock.lock()
                defer { lock.unlock() }
                guard !signaled else { return }
                signaled = true
                self.port = port
                self.error = error
                sem.signal()
            }
        }
        let box = PortBox()
        let proxy = LocalProxyServer(
            config: LocalProxyServer.Config(
                port: 0,
                maxConcurrentFlows: 16,
                allowLoopbackTargetsForTests: allowLoopback,
                connectTimeoutSeconds: 3.0,
                idleTimeoutSeconds: 5.0
            ),
            evaluatePolicy: evaluatePolicy,
            onBytes: onBytes,
            onOutcome: onOutcome,
            onStateChange: { state in
                switch state {
                case .listening(let port):
                    box.finish(port: port, sem: ready)
                case .failed(let message):
                    box.finish(error: message, sem: ready)
                default:
                    break
                }
            }
        )
        try proxy.start()
        guard ready.wait(timeout: .now() + 5) == .success else {
            proxy.stop()
            throw NSError(domain: "LocalProxyLoopbackTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "proxy listen timeout"])
        }
        if let err = box.error {
            proxy.stop()
            throw NSError(domain: "LocalProxyLoopbackTests", code: 2, userInfo: [NSLocalizedDescriptionKey: err])
        }
        guard let port = box.port else {
            proxy.stop()
            throw NSError(domain: "LocalProxyLoopbackTests", code: 3, userInfo: [NSLocalizedDescriptionKey: "missing proxy port"])
        }
        return (proxy, port)
    }

    private func connectLoopback(port: UInt16) throws -> NWConnection {
        let conn = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
        let sem = DispatchSemaphore(value: 0)
        final class Flag: @unchecked Sendable {
            let lock = NSLock()
            var done = false
            var failed = false
            func complete(failed: Bool, sem: DispatchSemaphore) {
                lock.lock()
                defer { lock.unlock() }
                guard !done else { return }
                done = true
                self.failed = failed
                sem.signal()
            }
        }
        let flag = Flag()
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready: flag.complete(failed: false, sem: sem)
            case .failed, .cancelled: flag.complete(failed: true, sem: sem)
            default: break
            }
        }
        conn.start(queue: queue)
        guard sem.wait(timeout: .now() + 5) == .success, !flag.failed else {
            conn.cancel()
            throw NSError(domain: "LocalProxyLoopbackTests", code: 4, userInfo: [NSLocalizedDescriptionKey: "client connect failed"])
        }
        return conn
    }

    private func send(_ conn: NWConnection, data: Data?, final: Bool = false, label: String = "send") throws {
        let sem = DispatchSemaphore(value: 0)
        final class ErrBox: @unchecked Sendable { var error: Error? }
        let box = ErrBox()
        conn.send(
            content: data,
            contentContext: final ? .finalMessage : .defaultMessage,
            isComplete: final,
            completion: .contentProcessed { err in
                box.error = err
                sem.signal()
            }
        )
        guard sem.wait(timeout: .now() + 5) == .success else {
            throw NSError(domain: "LocalProxyLoopbackTests", code: 5, userInfo: [NSLocalizedDescriptionKey: "\(label) timeout"])
        }
        if let err = box.error { throw err }
    }

    private static func receiveExact(_ conn: NWConnection, count: Int) throws -> Data {
        var collected = Data()
        collected.reserveCapacity(count)
        let deadline = Date().addingTimeInterval(5)
        while collected.count < count {
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else {
                throw NSError(domain: "LocalProxyLoopbackTests", code: 6, userInfo: [NSLocalizedDescriptionKey: "receive timeout"])
            }
            let sem = DispatchSemaphore(value: 0)
            final class ChunkBox: @unchecked Sendable {
                var data: Data?
                var isComplete = false
                var error: Error?
            }
            let box = ChunkBox()
            conn.receive(minimumIncompleteLength: 1, maximumLength: count - collected.count) { data, _, isComplete, error in
                box.data = data
                box.isComplete = isComplete
                box.error = error
                sem.signal()
            }
            guard sem.wait(timeout: .now() + remaining) == .success else {
                throw NSError(domain: "LocalProxyLoopbackTests", code: 6, userInfo: [NSLocalizedDescriptionKey: "receive wait timeout"])
            }
            if let err = box.error { throw err }
            if let chunk = box.data { collected.append(chunk) }
            if box.isComplete { break }
        }
        return collected
    }

    private func deterministicPayload(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        for i in 0..<count {
            bytes[i] = UInt8((i * 31 + 7) & 0xFF)
        }
        return Data(bytes)
    }

    func testHTTPConnectLoopbackEchoAndMetrics() throws {
        let echo = try EchoServer(queue: queue)
        defer { echo.stop() }

        final class Stats: @unchecked Sendable {
            let lock = NSLock()
            var up: UInt64 = 0
            var down: UInt64 = 0
            var outcomes: [FlowOutcome] = []
        }
        let stats = Stats()
        let outcomeSem = DispatchSemaphore(value: 0)

        let (proxy, proxyPort) = try startProxy(
            allowLoopback: true,
            onBytes: { u, d in
                stats.lock.lock()
                stats.up += u
                stats.down += d
                stats.lock.unlock()
            },
            onOutcome: { outcome in
                stats.lock.lock()
                stats.outcomes.append(outcome)
                stats.lock.unlock()
                outcomeSem.signal()
            }
        )
        defer { proxy.stop() }

        let client = try connectLoopback(port: proxyPort)
        defer { client.cancel() }

        let req = Data("CONNECT 127.0.0.1:\(echo.port) HTTP/1.1\r\nHost: 127.0.0.1:\(echo.port)\r\n\r\n".utf8)
        try send(client, data: req, label: "http_connect_req")
        let statusBytes = try Self.receiveExact(client, count: 39) // "HTTP/1.1 200 Connection Established\r\n\r\n"
        XCTAssertEqual(String(data: statusBytes, encoding: .utf8), "HTTP/1.1 200 Connection Established\r\n\r\n")

        let payload = deterministicPayload(count: 32_768)
        let recvGroup = DispatchGroup()
        final class RecvBox: @unchecked Sendable { var data: Data?; var error: Error? }
        let recvBox = RecvBox()
        recvGroup.enter()
        DispatchQueue.global().async {
            do { recvBox.data = try Self.receiveExact(client, count: payload.count) }
            catch { recvBox.error = error }
            recvGroup.leave()
        }
        try send(client, data: payload, final: false, label: "http_payload")
        try send(client, data: nil, final: true, label: "http_eof")
        XCTAssertEqual(recvGroup.wait(timeout: .now() + 5), .success)
        if let err = recvBox.error { throw err }
        XCTAssertEqual(recvBox.data, payload)

        XCTAssertEqual(outcomeSem.wait(timeout: .now() + 5), .success)
        stats.lock.lock()
        let up = stats.up
        let down = stats.down
        let outcomes = stats.outcomes
        stats.lock.unlock()
        XCTAssertEqual(up, UInt64(payload.count))
        XCTAssertEqual(down, UInt64(payload.count))
        XCTAssertEqual(outcomes, [.success])
    }

    func testSOCKS5LoopbackEcho() throws {
        let echo = try EchoServer(queue: queue)
        defer { echo.stop() }

        let outcomeSem = DispatchSemaphore(value: 0)
        let (proxy, proxyPort) = try startProxy(
            allowLoopback: true,
            onOutcome: { _ in outcomeSem.signal() }
        )
        defer { proxy.stop() }

        let client = try connectLoopback(port: proxyPort)
        defer { client.cancel() }

        try send(client, data: Data([0x05, 0x01, 0x00]), label: "socks_greeting")
        let greetingReply = try Self.receiveExact(client, count: 2)
        XCTAssertEqual(greetingReply, Data([0x05, 0x00]))

        let pHigh = UInt8((echo.port >> 8) & 0xFF)
        let pLow = UInt8(echo.port & 0xFF)
        try send(client, data: Data([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pHigh, pLow]), label: "socks_connect")
        let connectReply = try Self.receiveExact(client, count: 10)
        XCTAssertEqual(connectReply.prefix(2), Data([0x05, 0x00]))

        let payload = deterministicPayload(count: 32_768)
        let recvGroup = DispatchGroup()
        final class RecvBox: @unchecked Sendable { var data: Data?; var error: Error? }
        let recvBox = RecvBox()
        recvGroup.enter()
        DispatchQueue.global().async {
            do { recvBox.data = try Self.receiveExact(client, count: payload.count) }
            catch { recvBox.error = error }
            recvGroup.leave()
        }
        try send(client, data: payload, final: false, label: "socks_payload")
        try send(client, data: nil, final: true, label: "socks_eof")
        XCTAssertEqual(recvGroup.wait(timeout: .now() + 5), .success)
        if let err = recvBox.error { throw err }
        XCTAssertEqual(recvBox.data, payload)
        XCTAssertEqual(outcomeSem.wait(timeout: .now() + 5), .success)
    }

    func testSOCKS5PipelinedGreetingAndConnect() throws {
        let echo = try EchoServer(queue: queue)
        defer { echo.stop() }

        let outcomeSem = DispatchSemaphore(value: 0)
        let (proxy, proxyPort) = try startProxy(
            allowLoopback: true,
            onOutcome: { _ in outcomeSem.signal() }
        )
        defer { proxy.stop() }

        let client = try connectLoopback(port: proxyPort)
        defer { client.cancel() }

        let pHigh = UInt8((echo.port >> 8) & 0xFF)
        let pLow = UInt8(echo.port & 0xFF)
        let pipelined = Data([
            0x05, 0x01, 0x00,
            0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pHigh, pLow,
        ])
        try send(client, data: pipelined, label: "socks_pipelined")

        let greetingReply = try Self.receiveExact(client, count: 2)
        XCTAssertEqual(greetingReply, Data([0x05, 0x00]))

        let connectReply = try Self.receiveExact(client, count: 10)
        XCTAssertEqual(connectReply.prefix(4), Data([0x05, 0x00, 0x00, 0x01]))

        let payload = deterministicPayload(count: 32_768)
        let recvGroup = DispatchGroup()
        final class RecvBox: @unchecked Sendable { var data: Data?; var error: Error? }
        let recvBox = RecvBox()
        recvGroup.enter()
        DispatchQueue.global().async {
            do { recvBox.data = try Self.receiveExact(client, count: payload.count) }
            catch { recvBox.error = error }
            recvGroup.leave()
        }
        try send(client, data: payload, final: false, label: "socks_pipelined_payload")
        try send(client, data: nil, final: true, label: "socks_pipelined_eof")
        XCTAssertEqual(recvGroup.wait(timeout: .now() + 5), .success)
        if let err = recvBox.error { throw err }
        XCTAssertEqual(recvBox.data, payload)
        XCTAssertEqual(outcomeSem.wait(timeout: .now() + 5), .success)
    }

    func testSOCKS5PipelinedGreetingConnectAndEarlyData() throws {
        let echo = try EchoServer(queue: queue)
        defer { echo.stop() }

        let outcomeSem = DispatchSemaphore(value: 0)
        let (proxy, proxyPort) = try startProxy(
            allowLoopback: true,
            onOutcome: { _ in outcomeSem.signal() }
        )
        defer { proxy.stop() }

        let client = try connectLoopback(port: proxyPort)
        defer { client.cancel() }

        let pHigh = UInt8((echo.port >> 8) & 0xFF)
        let pLow = UInt8(echo.port & 0xFF)
        let earlyPayload = Data("HELLO-EARLY".utf8)
        var pipelined = Data([
            0x05, 0x01, 0x00,
            0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, pHigh, pLow,
        ])
        pipelined.append(earlyPayload)
        try send(client, data: pipelined, label: "socks_pipelined_early")

        let greetingReply = try Self.receiveExact(client, count: 2)
        XCTAssertEqual(greetingReply, Data([0x05, 0x00]))

        let connectReply = try Self.receiveExact(client, count: 10)
        XCTAssertEqual(connectReply.prefix(4), Data([0x05, 0x00, 0x00, 0x01]))

        let echoed = try Self.receiveExact(client, count: earlyPayload.count)
        XCTAssertEqual(echoed, earlyPayload)

        try send(client, data: nil, final: true, label: "socks_pipelined_early_eof")
        XCTAssertEqual(outcomeSem.wait(timeout: .now() + 5), .success)
    }

    func testSSRFGuardBlocksLoopbackAndMetadataByDefault() throws {
        let echo = try EchoServer(queue: queue)
        defer { echo.stop() }

        let (proxy, proxyPort) = try startProxy(allowLoopback: false)
        defer { proxy.stop() }

        // HTTP CONNECT to 127.0.0.1 must be refused with 403 Forbidden.
        let httpClient = try connectLoopback(port: proxyPort)
        defer { httpClient.cancel() }
        try send(httpClient, data: Data("CONNECT 127.0.0.1:\(echo.port) HTTP/1.1\r\n\r\n".utf8))
        let httpReply = try Self.receiveExact(httpClient, count: 47)
        XCTAssertTrue(String(data: httpReply, encoding: .utf8)?.contains("403 Forbidden") == true)

        // SOCKS5 CONNECT to link-local metadata 169.254.169.254:80 must be refused with 0x02.
        let socksClient = try connectLoopback(port: proxyPort)
        defer { socksClient.cancel() }
        try send(socksClient, data: Data([0x05, 0x01, 0x00]))
        XCTAssertEqual(try Self.receiveExact(socksClient, count: 2), Data([0x05, 0x00]))
        try send(socksClient, data: Data([0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0x00, 0x50]))
        let socksReply = try Self.receiveExact(socksClient, count: 10)
        XCTAssertEqual(socksReply.prefix(2), Data([0x05, 0x02]))
    }

    private func syntheticClientHello(host: String) -> Data {
        let hostBytes = Array(host.utf8)
        let sniListLen = 1 + 2 + hostBytes.count
        let sniExtLen = 2 + sniListLen
        var body: [UInt8] = [0x03, 0x03]
        body.append(contentsOf: [UInt8](repeating: 0xAA, count: 32))
        body.append(0x00) // session id len
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // cipher suites
        body.append(contentsOf: [0x01, 0x00]) // compression
        let extsLen = 4 + sniExtLen
        body.append(contentsOf: [UInt8((extsLen >> 8) & 0xFF), UInt8(extsLen & 0xFF)])
        body.append(contentsOf: [0x00, 0x00]) // SNI ext
        body.append(contentsOf: [UInt8((sniExtLen >> 8) & 0xFF), UInt8(sniExtLen & 0xFF)])
        body.append(contentsOf: [UInt8((sniListLen >> 8) & 0xFF), UInt8(sniListLen & 0xFF)])
        body.append(0x00)
        body.append(contentsOf: [UInt8((hostBytes.count >> 8) & 0xFF), UInt8(hostBytes.count & 0xFF)])
        body.append(contentsOf: hostBytes)

        var hs: [UInt8] = [0x01, UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)]
        hs.append(contentsOf: body)

        var rec: [UInt8] = [0x16, 0x03, 0x01, UInt8((hs.count >> 8) & 0xFF), UInt8(hs.count & 0xFF)]
        rec.append(contentsOf: hs)
        return Data(rec)
    }

    func testTLSRecMidSLDThroughLocalProxyAndPACServer() throws {
        let echo = try EchoServer(queue: queue)
        defer { echo.stop() }

        let ready = DispatchSemaphore(value: 0)
        final class PortBox: @unchecked Sendable { var port: UInt16 = 0 }
        let box = PortBox()
        let proxy = LocalProxyServer(
            config: LocalProxyServer.Config(
                port: 0,
                allowLoopbackTargetsForTests: true,
                strategy: .tlsRecMidSLD,
                splitDelayMS: 1
            ),
            evaluatePolicy: { _ in .unsupported },
            onStateChange: { state in
                if case .listening(let p) = state {
                    box.port = p
                    ready.signal()
                }
            }
        )
        try proxy.start()
        defer { proxy.stop() }
        XCTAssertEqual(ready.wait(timeout: .now() + 5), .success)

        let client = try connectLoopback(port: box.port)
        defer { client.cancel() }
        try send(client, data: Data("CONNECT 127.0.0.1:\(echo.port) HTTP/1.1\r\n\r\n".utf8))
        _ = try Self.receiveExact(client, count: 39)

        let ch = syntheticClientHello(host: "www.youtube.com")
        let expectedLen = ch.count + 5 // two TLS record headers instead of one
        let recvGroup = DispatchGroup()
        final class RecvBox: @unchecked Sendable { var data: Data?; var error: Error? }
        let recvBox = RecvBox()
        recvGroup.enter()
        DispatchQueue.global().async {
            do { recvBox.data = try Self.receiveExact(client, count: expectedLen) }
            catch { recvBox.error = error }
            recvGroup.leave()
        }
        try send(client, data: ch, final: false, label: "tls_ch")
        try send(client, data: nil, final: true, label: "tls_eof")
        XCTAssertEqual(recvGroup.wait(timeout: .now() + 5), .success)
        if let err = recvBox.error { throw err }
        let out = try XCTUnwrap(recvBox.data)
        XCTAssertEqual(out.count, expectedLen)
        let len1 = (Int(out[3]) << 8) | Int(out[4])
        let rec2 = 5 + len1
        XCTAssertEqual(Array(out[0..<3]), [0x16, 0x03, 0x01])
        XCTAssertEqual(Array(out[rec2..<rec2 + 3]), [0x16, 0x03, 0x01])
        var reassembled = Data()
        reassembled.append(out[5..<rec2])
        reassembled.append(out[rec2 + 5..<out.count])
        XCTAssertEqual(reassembled, ch.dropFirst(5))

        // Verify PAC generation + PACServer HTTP response on loopback.
        let rules = """
        version = 1
        [[rules]]
        pattern = "*.youtube.com"
        action = "allow"
        strategy_candidates = ["macos_tlsrec_midsld"]
        """
        let pacBody = try XCTUnwrap(RustPolicy.generatePAC(base: rules, proxyPort: 10808))
        XCTAssertTrue(pacBody.contains("SOCKS5 127.0.0.1:10808"))
        let pacReady = DispatchSemaphore(value: 0)
        let pacBox = PortBox()
        let pacServer = PACServer(port: 0, initialPAC: pacBody) { state in
            if case .listening(let p) = state {
                pacBox.port = p
                pacReady.signal()
            }
        }
        try pacServer.start()
        defer { pacServer.stop() }
        XCTAssertEqual(pacReady.wait(timeout: .now() + 5), .success)

        let pacClient = try connectLoopback(port: pacBox.port)
        defer { pacClient.cancel() }
        try send(pacClient, data: Data("GET /adaptivedpi.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".utf8))
        let pacResp = try Self.receiveExact(pacClient, count: 4096)
        let pacText = try XCTUnwrap(String(data: pacResp, encoding: .utf8))
        XCTAssertTrue(pacText.contains("application/x-ns-proxy-autoconfig"))
        XCTAssertTrue(pacText.contains("youtube.com"))
    }

    func testLocalProxyForwardsToTier1UpstreamWhenEnabled() throws {
        final class RequestBox: @unchecked Sendable {
            let lock = NSLock()
            var received = ""
        }
        let reqBox = RequestBox()
        let connectSeen = DispatchSemaphore(value: 0)

        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: .any)
        params.allowLocalEndpointReuse = true
        let mockListener = try NWListener(using: params)
        let mockReady = DispatchSemaphore(value: 0)
        final class ErrBox: @unchecked Sendable { var error: Error? }
        let errBox = ErrBox()
        mockListener.stateUpdateHandler = { state in
            switch state {
            case .ready: mockReady.signal()
            case .failed(let err):
                errBox.error = err
                mockReady.signal()
            default: break
            }
        }
        let echoPump: @Sendable (NWConnection) -> Void = { conn in
            @Sendable func pump() {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { data, _, isComplete, error in
                    if error != nil {
                        conn.cancel()
                        return
                    }
                    if let data, !data.isEmpty {
                        conn.send(
                            content: data,
                            contentContext: isComplete ? .finalMessage : .defaultMessage,
                            isComplete: isComplete,
                            completion: .contentProcessed { sendErr in
                                if sendErr != nil || isComplete {
                                    conn.cancel()
                                } else {
                                    pump()
                                }
                            }
                        )
                    } else if isComplete {
                        conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                            conn.cancel()
                        })
                    }
                }
            }
            pump()
        }
        let testQueue = queue
        mockListener.newConnectionHandler = { conn in
            conn.start(queue: testQueue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { data, _, _, err in
                guard err == nil, let data, let text = String(data: data, encoding: .utf8) else {
                    conn.cancel()
                    return
                }
                reqBox.lock.lock()
                reqBox.received = text
                reqBox.lock.unlock()
                connectSeen.signal()
                let ok = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                conn.send(content: ok, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        conn.cancel()
                        return
                    }
                    echoPump(conn)
                })
            }
        }
        mockListener.start(queue: queue)
        defer { mockListener.cancel() }
        XCTAssertEqual(mockReady.wait(timeout: .now() + 5), .success)
        if let err = errBox.error { throw err }
        let mockPort = try XCTUnwrap(mockListener.port?.rawValue)

        let outcomeSem = DispatchSemaphore(value: 0)
        let (proxy, proxyPort) = try startProxy(
            allowLoopback: true,
            evaluatePolicy: { _ in .unsupported },
            onOutcome: { _ in outcomeSem.signal() }
        )
        defer { proxy.stop() }
        proxy.setTier1ForwardPort(mockPort)

        let client = try connectLoopback(port: proxyPort)
        defer { client.cancel() }

        let targetPort: UInt16 = 443
        let req = Data("CONNECT 127.0.0.1:\(targetPort) HTTP/1.1\r\nHost: 127.0.0.1:\(targetPort)\r\n\r\n".utf8)
        try send(client, data: req, label: "tier1_connect")
        let statusBytes = try Self.receiveExact(client, count: 39)
        XCTAssertEqual(String(data: statusBytes, encoding: .utf8), "HTTP/1.1 200 Connection Established\r\n\r\n")

        XCTAssertEqual(connectSeen.wait(timeout: .now() + 5), .success)
        reqBox.lock.lock()
        let mockReceived = reqBox.received
        reqBox.lock.unlock()
        XCTAssertTrue(mockReceived.contains("CONNECT 127.0.0.1:\(targetPort)"))

        let payload = Data("VIA-TIER1".utf8)
        try send(client, data: payload, final: false, label: "tier1_payload")
        let echoed = try Self.receiveExact(client, count: payload.count)
        XCTAssertEqual(echoed, payload)

        try send(client, data: nil, final: true, label: "tier1_eof")
        XCTAssertEqual(outcomeSem.wait(timeout: .now() + 5), .success)
    }

    func testLocalProxyDoesNotForwardUnmatchedToTier1Upstream() throws {
        let echo = try EchoServer(queue: queue)
        defer { echo.stop() }

        let tier1Hit = DispatchSemaphore(value: 0)
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: .any)
        params.allowLocalEndpointReuse = true
        let mockListener = try NWListener(using: params)
        let mockReady = DispatchSemaphore(value: 0)
        final class ErrBox: @unchecked Sendable { var error: Error? }
        let errBox = ErrBox()
        mockListener.stateUpdateHandler = { state in
            switch state {
            case .ready: mockReady.signal()
            case .failed(let err):
                errBox.error = err
                mockReady.signal()
            default: break
            }
        }
        mockListener.newConnectionHandler = { conn in
            tier1Hit.signal()
            conn.cancel()
        }
        mockListener.start(queue: queue)
        defer { mockListener.cancel() }
        XCTAssertEqual(mockReady.wait(timeout: .now() + 5), .success)
        if let err = errBox.error { throw err }
        let mockPort = try XCTUnwrap(mockListener.port?.rawValue)

        let outcomeSem = DispatchSemaphore(value: 0)
        let (proxy, proxyPort) = try startProxy(
            allowLoopback: true,
            evaluatePolicy: { _ in .unmatched },
            onOutcome: { _ in outcomeSem.signal() }
        )
        defer { proxy.stop() }
        proxy.setTier1ForwardPort(mockPort)

        let client = try connectLoopback(port: proxyPort)
        defer { client.cancel() }

        let req = Data("CONNECT 127.0.0.1:\(echo.port) HTTP/1.1\r\nHost: 127.0.0.1:\(echo.port)\r\n\r\n".utf8)
        try send(client, data: req, label: "unmatched_connect")
        let statusBytes = try Self.receiveExact(client, count: 39)
        XCTAssertEqual(String(data: statusBytes, encoding: .utf8), "HTTP/1.1 200 Connection Established\r\n\r\n")

        let payload = Data("DIRECT-PASSTHROUGH".utf8)
        try send(client, data: payload, final: false, label: "unmatched_payload")
        let echoed = try Self.receiveExact(client, count: payload.count)
        XCTAssertEqual(echoed, payload)
        XCTAssertEqual(tier1Hit.wait(timeout: .now() + 0.2), .timedOut)

        try send(client, data: nil, final: true, label: "unmatched_eof")
        XCTAssertEqual(outcomeSem.wait(timeout: .now() + 5), .success)
    }
}
