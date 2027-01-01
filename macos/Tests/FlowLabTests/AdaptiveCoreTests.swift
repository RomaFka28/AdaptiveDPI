import Foundation
import Network
import XCTest
@testable import AdaptiveCore

final class AdaptiveCoreTests: XCTestCase {
    func testRustExtendedCapabilitiesMetricsAndUpdateVerification() throws {
        let policy = try RustPolicy()
        let caps = try XCTUnwrap(RustPolicy.capabilities(mode: .localConnectProxy))
        XCTAssertTrue(caps.backend.supports_direct)
        XCTAssertFalse(caps.backend.supports_packet_split)
        XCTAssertFalse(caps.backend.supports_fake_packets)
        XCTAssertFalse(caps.backend.supports_udp_transform)
        XCTAssertEqual(caps.network_extension_signing, "blocked_requires_apple_developer_team")
        XCTAssertTrue(caps.strategies.first(where: { $0.id == "direct" })?.supported == true)
        XCTAssertTrue(caps.strategies.first(where: { $0.id == "tls_split" })?.supported == false)

        policy.recordBytes(upstream: 256, downstream: 512)
        XCTAssertEqual(policy.recordOutcome(strategy: "direct", outcome: .cancelled), 0)
        XCTAssertEqual(policy.recordOutcome(strategy: "direct", outcome: .pathChanged), 0)
        XCTAssertEqual(policy.recordOutcome(strategy: "direct", outcome: .dnsFailure), 0)
        let metrics = try XCTUnwrap(policy.metricsSnapshot())
        XCTAssertEqual(metrics.bytes.upstream, 256)
        XCTAssertEqual(metrics.bytes.downstream, 512)
        XCTAssertEqual(metrics.outcomes.cancelled, 1)
        XCTAssertEqual(metrics.outcomes.path_changed, 1)
        XCTAssertEqual(metrics.outcomes.dns_failure, 1)

        let sha = String(repeating: "a", count: 64)
        let manifest = """
        {"version":"1.2.0","ipc_protocol_version":1,"team_id":"TEAM123","bundle_id":"com.adaptivedpi.mac","payload_sha256":"\(sha)","signature_present":true}
        """
        let ok = try XCTUnwrap(RustPolicy.verifyUpdate(
            manifestJSON: manifest,
            currentVersion: "1.1.3",
            expectedTeamID: "TEAM123",
            expectedBundleID: "com.adaptivedpi.mac",
            expectedIPCVersion: 1,
            actualSHA256: sha
        ))
        XCTAssertTrue(ok.allowed)

        let downgrade = try XCTUnwrap(RustPolicy.verifyUpdate(
            manifestJSON: manifest,
            currentVersion: "1.2.0",
            expectedTeamID: "TEAM123",
            expectedBundleID: "com.adaptivedpi.mac",
            expectedIPCVersion: 1,
            actualSHA256: sha
        ))
        XCTAssertFalse(downgrade.allowed)
        XCTAssertEqual(downgrade.reason, "downgrade_or_same_version")
    }

    func testXPCContractAndPeerValidation() throws {
        let req = XPCRequest(command: .metrics)
        let encoded = try XPCCodec.encodeRequest(req)
        let decoded = try XPCCodec.decodeRequest(encoded)
        XCTAssertEqual(decoded.requestID, req.requestID)

        let badVersion = XPCRequest(protocolVersion: 99, command: .status)
        XCTAssertThrowsError(try XPCCodec.encodeRequest(badVersion)) { err in
            XCTAssertEqual(err as? XPCError, .unsupportedVersion(99))
        }

        let hugePayload = Data(repeating: 0x41, count: XPCProtocol.maxMessageBytes)
        let huge = XPCRequest(command: .reloadPolicy, payload: hugePayload)
        XCTAssertThrowsError(try XPCCodec.encodeRequest(huge))

        let wrongID = try XPCCodec.encodeResponse(XPCResponse(requestID: UUID(), ok: true))
        XCTAssertThrowsError(try XPCCodec.decodeResponse(wrongID, expectedID: req.requestID)) { err in
            XCTAssertEqual(err as? XPCError, .requestIDMismatch)
        }

        let validator = PeerIdentityValidator(
            expectedTeamID: "TEAM123",
            allowedBundleIDs: ["com.adaptivedpi.mac", "com.adaptivedpi.mac.proxy"]
        )
        XCTAssertNoThrow(try validator.validate(
            PeerIdentity(teamID: "TEAM123", bundleID: "com.adaptivedpi.mac", matchesDesignatedRequirement: true)
        ).get())
        XCTAssertThrowsError(try validator.validate(
            PeerIdentity(teamID: "WRONG", bundleID: "com.adaptivedpi.mac", matchesDesignatedRequirement: true)
        ).get())
        XCTAssertThrowsError(try validator.validate(
            PeerIdentity(teamID: "TEAM123", bundleID: "com.adaptivedpi.mac", matchesDesignatedRequirement: false)
        ).get())
    }

    func testSystemExtensionLifecycleAndTransparentFlowGate() {
        var blocked = SystemExtensionLifecycle(hasValidSigningIdentity: false)
        XCTAssertFalse(blocked.state.isTransparentReady)
        blocked.apply(.requestSubmitted)
        XCTAssertFalse(blocked.state.isTransparentReady)

        var signed = SystemExtensionLifecycle(hasValidSigningIdentity: true)
        signed.apply(.requestSubmitted)
        signed.apply(.needsApproval)
        XCTAssertFalse(signed.state.isTransparentReady)
        signed.apply(.completed(providerVersion: "1.1.3", ruleGeneration: 4))
        XCTAssertTrue(signed.state.isTransparentReady)
        signed.apply(.deactivationSubmitted)
        signed.apply(.deactivated)
        XCTAssertEqual(signed.state, .notInstalled)

        XCTAssertFalse(TransparentFlowGate.evaluate(
            metadata: FlowAdmissionMetadata(host: "example.com", isUDP: true),
            policyReason: { _ in .direct },
            hasAvailableSlot: true
        ).shouldClaim)
        XCTAssertFalse(TransparentFlowGate.evaluate(
            metadata: FlowAdmissionMetadata(host: "example.com", isUDP: false, isSelfProcess: true),
            policyReason: { _ in .direct },
            hasAvailableSlot: true
        ).shouldClaim)
        XCTAssertFalse(TransparentFlowGate.evaluate(
            metadata: FlowAdmissionMetadata(host: "example.com", isUDP: false, hasAmbiguousECH: true),
            policyReason: { _ in .direct },
            hasAvailableSlot: true
        ).shouldClaim)
        XCTAssertFalse(TransparentFlowGate.evaluate(
            metadata: FlowAdmissionMetadata(host: "example.com", isUDP: false),
            policyReason: { _ in .unsupported },
            hasAvailableSlot: true
        ).shouldClaim)
        XCTAssertFalse(TransparentFlowGate.evaluate(
            metadata: FlowAdmissionMetadata(host: "example.com", isUDP: false),
            policyReason: { _ in .direct },
            hasAvailableSlot: false
        ).shouldClaim)
    }

    func testProxyProtocolParsersAndSSRFGuard() {
        let http = Data("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".utf8)
        XCTAssertEqual(
            ProxyProtocolParser.parseHTTPConnect(http),
            ProxyTarget(host: "example.com", port: 443, protocolKind: "http_connect")
        )
        let httpV6 = Data("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n".utf8)
        XCTAssertEqual(
            ProxyProtocolParser.parseHTTPConnect(httpV6),
            ProxyTarget(host: "2001:db8::1", port: 443, protocolKind: "http_connect")
        )
        let socksDomain = Data([0x05, 0x01, 0x00, 0x03, 0x0B]) + Data("example.com".utf8) + Data([0x01, 0xBB])
        XCTAssertEqual(
            ProxyProtocolParser.parseSOCKS5ConnectRequest(socksDomain),
            ProxyTarget(host: "example.com", port: 443, protocolKind: "socks5")
        )
        let socksIPv4 = Data([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90])
        XCTAssertEqual(
            ProxyProtocolParser.parseSOCKS5ConnectRequest(socksIPv4),
            ProxyTarget(host: "127.0.0.1", port: 8080, protocolKind: "socks5")
        )
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("127.0.0.1", allowLoopbackForTests: false))
        XCTAssertFalse(ProxyTargetGuard.isBlockedHost("127.0.0.1", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("0:0:0:0:0:0:0:1", allowLoopbackForTests: false))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("::ffff:127.0.0.1", allowLoopbackForTests: false))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("::ffff:169.254.169.254", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("localhost.", allowLoopbackForTests: false))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("0x7f000001", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("2130706433", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("224.0.0.1", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("169.254.169.254", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("10.0.0.1", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("192.168.1.1", allowLoopbackForTests: true))
        XCTAssertTrue(ProxyTargetGuard.isBlockedHost("localhost.local", allowLoopbackForTests: true))
        // Legitimate domains starting with fc/fd must NOT be blocked as IPv6 ULA.
        XCTAssertFalse(ProxyTargetGuard.isBlockedHost("fcdn.net", allowLoopbackForTests: false))
        XCTAssertFalse(ProxyTargetGuard.isBlockedHost("fdic.gov", allowLoopbackForTests: false))
        XCTAssertFalse(ProxyTargetGuard.isBlockedHost("fc2.com", allowLoopbackForTests: false))
        // SOCKS5 ATYP=4 loopback canonicalization
        let socksV6Loopback = Data([0x05, 0x01, 0x00, 0x04]) + Data(repeating: 0, count: 15) + Data([0x01, 0x01, 0xBB])
        XCTAssertEqual(
            ProxyProtocolParser.parseSOCKS5ConnectRequest(socksV6Loopback)?.host,
            "::1"
        )
    }

    func testCalibrationRequiresExplicitCommandAndConfirmation() async throws {
        let runner = CalibrationRunner()
        do {
            _ = try await runner.run(userConfirmed: false, candidates: ["direct"]) { id, conf in
                CalibrationProbeResult(strategyID: id, bytesUsed: 64, elapsedMS: 10, outcome: .success, isConfirmation: conf)
            }
            XCTFail("Expected explicitCommandRequired")
        } catch let error as CalibrationError {
            XCTAssertEqual(error, .explicitCommandRequired)
        }

        let rejectedUnsupported = try await runner.run(userConfirmed: true, candidates: ["tls_split", "fake_tls"]) { id, conf in
            CalibrationProbeResult(strategyID: id, bytesUsed: 64, elapsedMS: 10, outcome: .success, isConfirmation: conf)
        }
        XCTAssertEqual(rejectedUnsupported, .rejected(reason: "no_passing_candidate", probesUsed: 0, bytesUsed: 0))

        let confirmed = try await runner.run(userConfirmed: true, candidates: ["tls_split", "direct"]) { id, conf in
            CalibrationProbeResult(strategyID: id, bytesUsed: 512, elapsedMS: 20, outcome: .success, isConfirmation: conf)
        }
        XCTAssertEqual(confirmed, .confirmed(strategyID: "direct", probesUsed: 2, bytesUsed: 1024))
    }

    func testDiagnosticsServiceHonesty() {
        let services = DiagnosticsService.defaultServices { host in
            host == "www.youtube.com" ? .unsupported : .unmatched
        }
        XCTAssertEqual(services.count, 5)
        XCTAssertTrue(services.first(where: { $0.id == "youtube" })?.policyReason.contains("unsupported") == true)
        XCTAssertTrue(services.first(where: { $0.id == "discord" })?.udpScope.contains("не поддерживается") == true)
        XCTAssertTrue(services.first(where: { $0.id == "roblox" })?.udpScope.contains("не поддерживается") == true)

        let doctor = DiagnosticsService.runDoctor(
            extensionState: .signingBlocked(reason: "no team"),
            proxyState: .stopped,
            pathSnapshot: nil,
            activeGeneration: 1
        )
        XCTAssertEqual(doctor.first(where: { $0.id == "signing" })?.status, "BLOCKED")
        XCTAssertEqual(doctor.first(where: { $0.id == "tls-mitm" })?.status, "PASS")
    }

    func testPerDomainAdaptiveFailoverViaRustABI() throws {
        let handle = try AdaptivePolicyHandle()
        let baseTOML = """
        version = 1

        [[rules]]
        pattern = "*.youtube.com"
        action = "allow"
        strategy_candidates = ["macos_tlsrec_midsld", "macos_tlsrec_sniext", "macos_clienthello_split", "direct"]
        """
        try handle.reload(base: baseTOML)

        // Unmatched domain always stays direct.
        XCTAssertEqual(handle.selectStrategy(for: "example.org"), .direct)

        // Matched domain starts on tlsRecMidSLD.
        XCTAssertEqual(handle.selectStrategy(for: "www.youtube.com"), .tlsRecMidSLD)

        // Neutral outcomes never trigger failover.
        XCTAssertEqual(handle.recordDomainOutcome(host: "www.youtube.com", strategy: .tlsRecMidSLD, outcome: .cancelled), 0)
        XCTAssertEqual(handle.recordDomainOutcome(host: "www.youtube.com", strategy: .tlsRecMidSLD, outcome: .dnsFailure), 0)
        XCTAssertEqual(handle.selectStrategy(for: "www.youtube.com"), .tlsRecMidSLD)

        // 2 transport failures fail over: tlsRecMidSLD -> tlsRecSNIExt -> clientHelloSplit -> direct.
        handle.recordDomainOutcome(host: "www.youtube.com", strategy: .tlsRecMidSLD, outcome: .transportFailure)
        XCTAssertEqual(handle.selectStrategy(for: "www.youtube.com"), .tlsRecMidSLD)
        handle.recordDomainOutcome(host: "www.youtube.com", strategy: .tlsRecMidSLD, outcome: .transportFailure)
        XCTAssertEqual(handle.selectStrategy(for: "www.youtube.com"), .tlsRecSNIExt)

        handle.recordDomainOutcome(host: "www.youtube.com", strategy: .tlsRecSNIExt, outcome: .transportFailure)
        handle.recordDomainOutcome(host: "www.youtube.com", strategy: .tlsRecSNIExt, outcome: .transportFailure)
        XCTAssertEqual(handle.selectStrategy(for: "www.youtube.com"), .clientHelloSplit)

        handle.recordDomainOutcome(host: "www.youtube.com", strategy: .clientHelloSplit, outcome: .transportFailure)
        handle.recordDomainOutcome(host: "www.youtube.com", strategy: .clientHelloSplit, outcome: .transportFailure)
        XCTAssertEqual(handle.selectStrategy(for: "www.youtube.com"), .direct)

        // Unmatched domain remains direct throughout.
        XCTAssertEqual(handle.selectStrategy(for: "example.org"), .direct)
    }

    func testSystemPACParsersAndRollbackRecord() throws {
        let orderOutput = """
        An asterisk (*) denotes that a network service is disabled.
        (1) Ethernet
        (Hardware Port: Ethernet, Device: en1)

        (*) Disabled Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)

        (3) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)

        (4) Bluetooth PAN
        (Hardware Port: Bluetooth PAN, Device: en7)
        """
        XCTAssertEqual(SystemPACManager.parseServiceName(orderOutput: orderOutput, device: "en0"), "Wi-Fi")
        XCTAssertEqual(SystemPACManager.parseServiceName(orderOutput: orderOutput, device: "en1"), "Ethernet")
        XCTAssertNil(SystemPACManager.parseServiceName(orderOutput: orderOutput, device: "en99"))

        let routeEn0 = """
           route to: default
        destination: default
               mask: default
            gateway: 192.168.1.1
          interface: en0
              flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
        """
        XCTAssertEqual(SystemPACManager.parseDefaultRouteInterface(routeOutput: routeEn0), "en0")

        let routeEn5 = """
        destination: default
          interface: en5
        """
        XCTAssertEqual(SystemPACManager.parseDefaultRouteInterface(routeOutput: routeEn5), "en5")

        let routeMissing = """
           route to: default
        destination: default
            gateway: 192.168.1.1
        """
        XCTAssertNil(SystemPACManager.parseDefaultRouteInterface(routeOutput: routeMissing))

        let fallbackOrder = """
        An asterisk (*) denotes that a network service is disabled.
        (*) Disabled Ethernet
        (Hardware Port: Ethernet, Device: en1)

        (1) VPN
        (Hardware Port: VPN, Device: utun3)

        (*) Disabled Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)

        (2) USB Ethernet
        (Hardware Port: USB 10/100/1000 LAN, Device: en5)

        (3) Wi-Fi
        (Hardware Port: Wi-Fi, Device: en0)
        """
        XCTAssertEqual(
            SystemPACManager.parseFirstActiveEthernetOrWiFiService(orderOutput: fallbackOrder),
            "USB Ethernet"
        )

        let autoEnabled = """
        URL: http://127.0.0.1:10809/adaptivedpi.pac
        Enabled: Yes
        """
        XCTAssertEqual(
            SystemPACManager.parseAutoProxyState(output: autoEnabled),
            AutoProxyState(url: "http://127.0.0.1:10809/adaptivedpi.pac", enabled: true)
        )

        let autoDisabled = """
        URL: (null)
        Enabled: No
        """
        XCTAssertEqual(
            SystemPACManager.parseAutoProxyState(output: autoDisabled),
            AutoProxyState(url: "", enabled: false)
        )

        let autoEmpty = ""
        XCTAssertEqual(
            SystemPACManager.parseAutoProxyState(output: autoEmpty),
            AutoProxyState(url: "", enabled: false)
        )

        let clashActive = """
        Enabled: Yes
        Server: 127.0.0.1
        Port: 7897
        Authenticated Proxy Enabled: 0
        """
        XCTAssertEqual(SystemPACManager.parseManualProxyConflict(output: clashActive), "127.0.0.1:7897")

        let proxyInactive = """
        Enabled: No
        Server: 127.0.0.1
        Port: 7897
        Authenticated Proxy Enabled: 0
        """
        XCTAssertNil(SystemPACManager.parseManualProxyConflict(output: proxyInactive))

        XCTAssertTrue(SystemPACManager.isValidLocalPACURL("http://127.0.0.1:10809/adaptivedpi.pac"))
        XCTAssertFalse(SystemPACManager.isValidLocalPACURL("http://example.com:10809/adaptivedpi.pac"))
        XCTAssertFalse(SystemPACManager.isValidLocalPACURL("http://127.0.0.1:10809/other.pac"))
        XCTAssertFalse(SystemPACManager.isValidLocalPACURL("http://127.0.0.1:0/adaptivedpi.pac"))
        XCTAssertFalse(SystemPACManager.isValidLocalPACURL("http://127.0.0.1:65536/adaptivedpi.pac"))
        XCTAssertFalse(SystemPACManager.isValidLocalPACURL("http://127.0.0.1:10809/adaptivedpi.pac\n"))

        let record = SystemPACRollbackRecord(
            serviceName: "Wi-Fi",
            wasEnabled: true,
            previousURL: "http://127.0.0.1:7897/old.pac",
            appliedURL: "http://127.0.0.1:10809/adaptivedpi.pac"
        )
        let encoded = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(SystemPACRollbackRecord.self, from: encoded)
        XCTAssertEqual(decoded, record)

        let httpRecord = SystemPACRollbackRecord(
            serviceName: "Wi-Fi",
            wasEnabled: false,
            previousURL: "",
            appliedURL: "http://127.0.0.1:10808",
            previousWebProxyEnabled: false,
            previousSecureWebProxyEnabled: true,
            managedHTTPProxy: true
        )
        let httpEncoded = try JSONEncoder().encode(httpRecord)
        let httpDecoded = try JSONDecoder().decode(SystemPACRollbackRecord.self, from: httpEncoded)
        XCTAssertEqual(httpDecoded, httpRecord)
        XCTAssertTrue(httpDecoded.managedHTTPProxy)
        XCTAssertFalse(httpDecoded.previousWebProxyEnabled)
        XCTAssertTrue(httpDecoded.previousSecureWebProxyEnabled)

        let legacyJSON = """
        {
          "serviceName": "Wi-Fi",
          "wasEnabled": false,
          "previousURL": "",
          "appliedURL": "http://127.0.0.1:10809/adaptivedpi.pac"
        }
        """
        let legacyDecoded = try JSONDecoder().decode(
            SystemPACRollbackRecord.self,
            from: Data(legacyJSON.utf8)
        )
        XCTAssertEqual(legacyDecoded.serviceName, "Wi-Fi")
        XCTAssertFalse(legacyDecoded.previousWebProxyEnabled)
        XCTAssertFalse(legacyDecoded.previousSecureWebProxyEnabled)
        XCTAssertFalse(legacyDecoded.managedHTTPProxy)
    }

    func testEvaluateLiveProxyStatusDetectsOwnHijackedAndDisabled() {
        let ownActive = """
        Enabled: Yes
        Server: 127.0.0.1
        Port: 10808
        Authenticated Proxy Enabled: 0
        """
        let clashActive = """
        Enabled: Yes
        Server: 127.0.0.1
        Port: 7897
        Authenticated Proxy Enabled: 0
        """
        let disabled = """
        Enabled: No
        Server: 127.0.0.1
        Port: 10808
        Authenticated Proxy Enabled: 0
        """

        XCTAssertEqual(
            SystemPACManager.evaluateLiveProxyStatus(
                serviceName: "Wi-Fi",
                ownPort: 10808,
                webOutput: ownActive,
                secureWebOutput: ownActive,
                socksOutput: ownActive
            ),
            .activeOnOwnProxy(serviceName: "Wi-Fi")
        )

        XCTAssertEqual(
            SystemPACManager.evaluateLiveProxyStatus(
                serviceName: "Wi-Fi",
                ownPort: 10808,
                webOutput: clashActive,
                secureWebOutput: ownActive,
                socksOutput: ownActive
            ),
            .hijackedByForeignProxy(serviceName: "Wi-Fi", endpoint: "127.0.0.1:7897")
        )

        XCTAssertEqual(
            SystemPACManager.evaluateLiveProxyStatus(
                serviceName: "Wi-Fi",
                ownPort: 10808,
                webOutput: ownActive,
                secureWebOutput: ownActive,
                socksOutput: clashActive
            ),
            .hijackedByForeignProxy(serviceName: "Wi-Fi", endpoint: "127.0.0.1:7897")
        )

        XCTAssertEqual(
            SystemPACManager.evaluateLiveProxyStatus(
                serviceName: "Wi-Fi",
                ownPort: 10808,
                webOutput: disabled,
                secureWebOutput: disabled,
                socksOutput: disabled
            ),
            .disabled(serviceName: "Wi-Fi")
        )
    }

    func testTier1LauncherCommandBuilderAndPathValidation() throws {
        let safeBin = "/Applications/AdaptiveDPI.app/Contents/MacOS/adpi-macos-packet"
        let safePID = "/Users/example/Library/Application Support/AdaptiveDPI/tier1.pid"
        XCTAssertTrue(Tier1Launcher.isSafeExecutablePath(safeBin))
        XCTAssertTrue(Tier1Launcher.isSafeExecutablePath(safePID))

        let unsafePaths = [
            "relative/path/adpi-macos-packet",
            "/tmp/../bin/adpi",
            "/tmp/bad'quote",
            "/tmp/bad\"quote",
            "/tmp/bad;cmd",
            "/tmp/$(whoami)",
            "/tmp/bad\nline",
            ""
        ]
        for bad in unsafePaths {
            XCTAssertFalse(Tier1Launcher.isSafeExecutablePath(bad), "Expected unsafe: \(bad)")
        }

        let cmd = try Tier1Launcher.buildAuthorizedShellCommand(
            binaryPath: safeBin,
            port: 10810,
            uid: 501,
            gid: 20,
            pidFilePath: safePID
        )
        XCTAssertEqual(
            cmd,
            "SUDO_UID=501 SUDO_GID=20 '\(safeBin)' --proxy-fake 10810 --strategy adaptive >/dev/null 2>&1 & echo $! > '\(safePID)'"
        )

        XCTAssertThrowsError(try Tier1Launcher.buildAuthorizedShellCommand(
            binaryPath: safeBin,
            port: 10810,
            uid: 0,
            gid: 20,
            pidFilePath: safePID
        ))
        XCTAssertThrowsError(try Tier1Launcher.buildAuthorizedShellCommand(
            binaryPath: safeBin,
            port: 443,
            uid: 501,
            gid: 20,
            pidFilePath: safePID
        ))

        let escaped = Tier1Launcher.buildAppleScriptSource(shellCommand: "echo \"a\\b\"")
        XCTAssertEqual(escaped, "do shell script \"echo \\\"a\\\\b\\\"\" with administrator privileges")
    }

    func testTier1LauncherCleanHostsCommandAndHostsPinDetection() throws {
        let safeBin = "/Applications/AdaptiveDPI.app/Contents/MacOS/adpi-macos-packet"
        XCTAssertEqual(
            try Tier1Launcher.buildCleanHostsShellCommand(binaryPath: safeBin),
            "'\(safeBin)' --clean-hosts"
        )
        XCTAssertThrowsError(try Tier1Launcher.buildCleanHostsShellCommand(binaryPath: "/tmp/bad;cmd"))
        XCTAssertThrowsError(try Tier1Launcher.buildCleanHostsShellCommand(binaryPath: "/tmp/../bin/adpi"))

        let tempDir = FileManager.default.temporaryDirectory
        let withoutPin = tempDir.appendingPathComponent("hosts-without-pin-\(UUID().uuidString)")
        let withPin = tempDir.appendingPathComponent("hosts-with-pin-\(UUID().uuidString)")
        defer {
            try? FileManager.default.removeItem(at: withoutPin)
            try? FileManager.default.removeItem(at: withPin)
        }

        try "127.0.0.1 localhost\n".write(to: withoutPin, atomically: true, encoding: .utf8)
        XCTAssertFalse(Tier1Launcher.hasAdaptiveDPIHostsPin(hostsPath: withoutPin.path))

        try "127.0.0.1 localhost\n# BEGIN AdaptiveDPI\n3.174.141.11 tr.rbxcdn.com\n# END AdaptiveDPI\n"
            .write(to: withPin, atomically: true, encoding: .utf8)
        XCTAssertTrue(Tier1Launcher.hasAdaptiveDPIHostsPin(hostsPath: withPin.path))
    }

    func testClashConfigPatcherPreservesSecretsAndIsIdempotent() throws {
        let input = """
        mixed-port: 7897
        proxies:
          - name: 'My Secret Node'
            type: 'vless'
            server: 'secret.example.net'
            port: 443
            uuid: '12345678-1234-1234-1234-123456789abc'
            password: 'super-secret-password-value'

        proxy-groups:
          - name: '🌍 Custom Select'
            type: 'select'
            proxies:
              - 'My Secret Node'

        rules:
          - 'DOMAIN-SUFFIX,discord.com,DIRECT'
          - DOMAIN-SUFFIX,x.com,DIRECT
          - 'DOMAIN-SUFFIX,github.com,🌍 Custom Select'
          - 'MATCH,🌍 Custom Select'
        """

        let result = try ClashConfigPatcher.patch(input)
        XCTAssertFalse(result.alreadyPatched)
        XCTAssertEqual(result.addedProxies, 2)
        XCTAssertEqual(result.fallbackGroup, "🌍 Custom Select")
        // 2 rewritten (discord.com, x.com) + 16 missing inserted (github.com already present) = 18
        XCTAssertEqual(result.updatedRules, 18)

        // Secrets must be preserved verbatim.
        XCTAssertTrue(result.patchedYAML.contains("uuid: '12345678-1234-1234-1234-123456789abc'"))
        XCTAssertTrue(result.patchedYAML.contains("password: 'super-secret-password-value'"))

        // Existing DIRECT rules rewritten to AdaptiveDPI group.
        XCTAssertTrue(result.patchedYAML.contains("- 'DOMAIN-SUFFIX,discord.com,🛡️ AdaptiveDPI'"))
        XCTAssertTrue(result.patchedYAML.contains("- DOMAIN-SUFFIX,x.com,🛡️ AdaptiveDPI"))
        // Existing non-DIRECT rule preserved.
        XCTAssertTrue(result.patchedYAML.contains("- 'DOMAIN-SUFFIX,github.com,🌍 Custom Select'"))

        // Fallback group references detected custom select group.
        XCTAssertTrue(result.patchedYAML.contains("- '🌍 Custom Select'"))

        // Missing rules inserted before MATCH,.
        let matchRange = try XCTUnwrap(result.patchedYAML.range(of: "- 'MATCH,🌍 Custom Select'"))
        for expectedRule in [
            "- 'DOMAIN-SUFFIX,discord.co,🛡️ AdaptiveDPI'",
            "- 'DOMAIN-SUFFIX,twitter.com,🛡️ AdaptiveDPI'",
            "- 'DOMAIN-SUFFIX,githubassets.com,🛡️ AdaptiveDPI'"
        ] {
            let ruleRange = try XCTUnwrap(result.patchedYAML.range(of: expectedRule), "Missing rule: \(expectedRule)")
            XCTAssertTrue(ruleRange.lowerBound < matchRange.lowerBound, "Rule not before MATCH: \(expectedRule)")
        }

        // Idempotency check.
        let second = try ClashConfigPatcher.patch(result.patchedYAML)
        XCTAssertTrue(second.alreadyPatched)
        XCTAssertEqual(second.addedProxies, 0)
        XCTAssertEqual(second.updatedRules, 0)
        XCTAssertEqual(second.fallbackGroup, result.fallbackGroup)
        XCTAssertEqual(second.patchedYAML, result.patchedYAML)
    }

    func testIPv6LiteralGuardAndClashPatcherExtraDomains() throws {
        XCTAssertTrue(ProxyTargetGuard.isIPv6Literal("2001:4860:4860::8888"))
        XCTAssertTrue(ProxyTargetGuard.isIPv6Literal("[2001:db8::1]"))
        XCTAssertFalse(ProxyTargetGuard.isIPv6Literal("1.1.1.1"))
        XCTAssertFalse(ProxyTargetGuard.isIPv6Literal("discord.com"))

        let extraDomains = ["soundcloud.com", "*.instagram.com", "discord.com", "127.0.0.1"]
        let normalized = ClashConfigPatcher.normalizeExtraDomains(extraDomains)
        XCTAssertEqual(normalized, ["soundcloud.com", "instagram.com"])

        let input = """
        mixed-port: 7897
        proxies:
          - name: 'My Secret Node'
            type: 'vless'
            server: 'secret.example.net'
            port: 443
            uuid: '12345678-1234-1234-1234-123456789abc'
            password: 'super-secret-password-value'

        proxy-groups:
          - name: '🚀 Proxy'
            type: 'select'
            proxies:
              - 'My Secret Node'

        rules:
          - 'MATCH,🚀 Proxy'
        """

        let patched = try ClashConfigPatcher.patch(input, extraDomains: extraDomains)
        XCTAssertFalse(patched.alreadyPatched)
        XCTAssertTrue(patched.patchedYAML.contains("uuid: '12345678-1234-1234-1234-123456789abc'"))
        XCTAssertTrue(patched.patchedYAML.contains("password: 'super-secret-password-value'"))

        let matchRange = try XCTUnwrap(patched.patchedYAML.range(of: "- 'MATCH,🚀 Proxy'"))
        let scRange = try XCTUnwrap(patched.patchedYAML.range(of: "- 'DOMAIN-SUFFIX,soundcloud.com,🛡️ AdaptiveDPI'"))
        let igRange = try XCTUnwrap(patched.patchedYAML.range(of: "- 'DOMAIN-SUFFIX,instagram.com,🛡️ AdaptiveDPI'"))
        XCTAssertTrue(scRange.lowerBound < matchRange.lowerBound)
        XCTAssertTrue(igRange.lowerBound < matchRange.lowerBound)
        XCTAssertFalse(patched.patchedYAML.contains("DOMAIN-SUFFIX,127.0.0.1"))

        let discordRule = "- 'DOMAIN-SUFFIX,discord.com,🛡️ AdaptiveDPI'"
        let discordOccurrences = patched.patchedYAML.components(separatedBy: discordRule).count - 1
        XCTAssertEqual(discordOccurrences, 1)

        let repatched = try ClashConfigPatcher.patch(patched.patchedYAML, extraDomains: extraDomains)
        XCTAssertTrue(repatched.alreadyPatched)
        XCTAssertEqual(repatched.updatedRules, 0)
        XCTAssertEqual(repatched.patchedYAML, patched.patchedYAML)

        let manualSnippet = ClashConfigPatcher.snippet(extraDomains: extraDomains)
        XCTAssertTrue(manualSnippet.contains("- 'DOMAIN-SUFFIX,soundcloud.com,🛡️ AdaptiveDPI'"))
        XCTAssertTrue(manualSnippet.contains("- 'DOMAIN-SUFFIX,instagram.com,🛡️ AdaptiveDPI'"))
        XCTAssertFalse(manualSnippet.contains("DOMAIN-SUFFIX,127.0.0.1"))
    }

    func testServiceProbeNormalizeHost() {
        XCTAssertEqual(
            ServiceProbe.normalizeHost(from: "https://RuTracker.org/forum/index.php?t=1"),
            "rutracker.org"
        )
        XCTAssertEqual(
            ServiceProbe.normalizeHost(from: "http://example.com:443/path"),
            "example.com"
        )
        XCTAssertEqual(
            ServiceProbe.normalizeHost(from: "  discord.com.  "),
            "discord.com"
        )
        XCTAssertNil(ServiceProbe.normalizeHost(from: "localhost"))
        XCTAssertNil(ServiceProbe.normalizeHost(from: "127.0.0.1"))
        XCTAssertNil(ServiceProbe.normalizeHost(from: ""))
        XCTAssertNil(ServiceProbe.normalizeHost(from: "not a host"))
        XCTAssertNil(ServiceProbe.normalizeHost(from: "no-dot"))
    }

    func testDoHResolverPinnedHostMatchingAndJSONParser() {
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("tr.rbxcdn.com"))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("t0.rbxcdn.com"))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("TR.RBXCDN.COM."))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("yt3.ggpht.com"))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("instagram.com"))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("www.instagram.com"))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("scontent.cdninstagram.com"))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("soundcloud.com"))
        XCTAssertTrue(DoHResolver.isDNSPinnedHost("a-v2.sndcdn.com"))

        XCTAssertFalse(DoHResolver.isDNSPinnedHost("roblox.com"))
        XCTAssertFalse(DoHResolver.isDNSPinnedHost("example.com"))
        XCTAssertFalse(DoHResolver.isDNSPinnedHost("rbxcdn.com"))
        XCTAssertFalse(DoHResolver.isDNSPinnedHost("evil-rbxcdn.com"))
        XCTAssertFalse(DoHResolver.isDNSPinnedHost("notinstagram.com"))
        XCTAssertFalse(DoHResolver.isDNSPinnedHost("fakesoundcloud.com"))

        let json = """
        {
          "Status": 0,
          "Answer": [
            {"name": "tr.rbxcdn.com.", "type": 5, "data": "edge.rbxcdn.com."},
            {"name": "edge.rbxcdn.com.", "type": 1, "data": "127.0.0.1"},
            {"name": "edge.rbxcdn.com.", "type": 1, "data": "10.0.0.1"},
            {"name": "edge.rbxcdn.com.", "type": 1, "data": "192.168.1.1"},
            {"name": "edge.rbxcdn.com.", "type": 1, "data": "169.254.169.254"},
            {"name": "edge.rbxcdn.com.", "type": 1, "data": "128.116.123.3"},
            {"name": "edge.rbxcdn.com.", "type": 1, "data": "128.116.123.3"},
            {"name": "edge.rbxcdn.com.", "type": 1, "data": "142.250.185.78"}
          ]
        }
        """
        XCTAssertEqual(
            DoHResolver.parseDoHJSONIPv4s(Data(json.utf8)),
            ["128.116.123.3", "142.250.185.78"]
        )
    }

    func testDiagnosisCodesCertaintyAndSchemaVersion() throws {
        XCTAssertEqual(DiagnosticsService.diagnosisSchemaVersion, 1)
        XCTAssertEqual(DiagnosticsService.certainty(for: .ok, controlOK: true), .confirmedOK)
        XCTAssertEqual(DiagnosticsService.certainty(for: .ok, controlOK: false), .confirmedOK)
        XCTAssertEqual(DiagnosticsService.certainty(for: .dnsBlocked, controlOK: true), .likelyDPI)
        XCTAssertEqual(DiagnosticsService.certainty(for: .dnsBlocked, controlOK: false), .observedFailure)
        XCTAssertEqual(DiagnosticsService.certainty(for: .tlsFailed, controlOK: true), .likelyDPI)
        XCTAssertEqual(DiagnosticsService.certainty(for: .tlsFailed, controlOK: false), .observedFailure)
        for code in [DiagnosisCode.tcpRefused, .tcpReset, .tcpTimeout, .tcpUnreachable] {
            XCTAssertEqual(DiagnosticsService.certainty(for: code, controlOK: true), .observedFailure)
            XCTAssertEqual(DiagnosticsService.certainty(for: code, controlOK: false), .observedFailure)
        }

        let verdict = DiagnosticsService.makeVerdict(
            code: .tcpRefused,
            controlOK: true,
            hint: "TCP port 443 refused"
        )
        let data = try JSONEncoder().encode(verdict)
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(obj["schema_version"] as? Int, 1)
        XCTAssertEqual(obj["verdict"] as? String, "tcp_refused")
        XCTAssertEqual(obj["outcome_class"] as? String, "tcp_refused")
        XCTAssertEqual(obj["certainty"] as? String, "observed_failure")
    }

    func testPublicReportSanitizerRedactsAndPseudonymizes() {
        var sanitizer = PublicReportSanitizer()
        let raw = """
        user path: /Users/roman/Desktop/secret.txt
        proxy: http://alice:superpass@203.0.113.10:7890
        repeat ip: 203.0.113.10 and other 198.51.100.7 and loopback 127.0.0.1
        token=abcdef1234567890
        ghp_1234567890abcdef123456
        Basic information stays readable
        control example.com private youtube.com again youtube.com
        """
        let out = sanitizer.sanitize(raw)
        XCTAssertTrue(out.contains("/Users/<user>/Desktop/secret.txt"))
        XCTAssertFalse(out.contains("roman"))
        XCTAssertFalse(out.contains("superpass"))
        XCTAssertFalse(out.contains("203.0.113.10"))
        XCTAssertFalse(out.contains("198.51.100.7"))
        XCTAssertTrue(out.contains("127.0.0.1"))
        XCTAssertTrue(out.contains("<IP-1>:7890"))
        XCTAssertEqual(out.components(separatedBy: "<IP-1>").count - 1, 2)
        XCTAssertTrue(out.contains("<IP-2>"))
        XCTAssertTrue(out.contains("token=[REDACTED]"))
        XCTAssertFalse(out.contains("ghp_1234567890abcdef123456"))
        XCTAssertTrue(out.contains("Basic information stays readable"))
        XCTAssertTrue(out.contains("example.com"))
        XCTAssertFalse(out.contains("youtube.com"))
        XCTAssertEqual(out.components(separatedBy: "<DOMAIN-1>").count - 1, 2)
    }

    func testPublicReportSanitizerEdgeCasesAndExportJSON() throws {
        var sanitizer = PublicReportSanitizer()
        let raw = #"""
        time=12:34:56 mac=aa:bb:cc:dd:ee:ff
        ipv6_short=2001:db8::1 ipv6_full=2001:db8:0:0:0:0:0:1
        ipv6_loopback=0:0:0:0:0:0:0:1 ipv6_unspec=:: ipv6_ll=fe80::1%12
        ipv6_not_ll=fe8::1 ipv6_not_mc=ff::1
        ipv6_mapped=::ffff:203.0.113.10 ipv6_embedded=2001:db8::192.0.2.1
        json={"token": "secret123", "api_key": "sk_123", "password": "hunter2"}
        compound auth_token=tok123 proxy_password=pw123 session_id=sid123 user_secret=sec123
        Authorization: CustomScheme rawsecret, next=ok
        Cookie: sid=abc; theme=dark
        proxy=http://alice:p@ss@203.0.113.10:7890/path?x=a@b
        paths /users/alice/docs (path=/home/bob) C:\\Users\\Alice\\AppData
        domains xn--p1ai-test.xn--p1ai пример.рф
        """#
        let out = sanitizer.sanitize(raw)

        // Timestamps and MAC addresses stay untouched.
        XCTAssertTrue(out.contains("time=12:34:56"))
        XCTAssertTrue(out.contains("mac=aa:bb:cc:dd:ee:ff"))

        // IPv6 canonicalization and strict preservation.
        XCTAssertFalse(out.contains("2001:db8::1"))
        XCTAssertFalse(out.contains("2001:db8:0:0:0:0:0:1"))
        XCTAssertEqual(out.components(separatedBy: "<IP-1>").count - 1, 2)
        XCTAssertTrue(out.contains("ipv6_loopback=0:0:0:0:0:0:0:1"))
        XCTAssertTrue(out.contains("ipv6_unspec=::"))
        XCTAssertTrue(out.contains("ipv6_ll=fe80::1%12"))
        XCTAssertFalse(out.contains("fe8::1"))
        XCTAssertFalse(out.contains("ff::1"))
        XCTAssertTrue(out.contains("ipv6_not_ll=<IP-2>"))
        XCTAssertTrue(out.contains("ipv6_not_mc=<IP-3>"))
        XCTAssertFalse(out.contains("::ffff:203.0.113.10"))
        XCTAssertFalse(out.contains(".0.113.10"))
        XCTAssertTrue(out.contains("ipv6_mapped=<IP-4>"))
        XCTAssertFalse(out.contains("2001:db8::192.0.2.1"))
        XCTAssertFalse(out.contains(".0.2.1"))
        XCTAssertTrue(out.contains("ipv6_embedded=<IP-5>"))

        // JSON-quoted and compound secret keys.
        XCTAssertFalse(out.contains("secret123"))
        XCTAssertFalse(out.contains("sk_123"))
        XCTAssertFalse(out.contains("hunter2"))
        XCTAssertTrue(out.contains(#""token": "[REDACTED]""#))
        XCTAssertTrue(out.contains(#""api_key": "[REDACTED]""#))
        XCTAssertTrue(out.contains(#""password": "[REDACTED]""#))
        XCTAssertTrue(out.contains("auth_token=[REDACTED]"))
        XCTAssertTrue(out.contains("proxy_password=[REDACTED]"))
        XCTAssertTrue(out.contains("session_id=[REDACTED]"))
        XCTAssertTrue(out.contains("user_secret=[REDACTED]"))

        // Auth/Cookie headers redact spaces up to delimiter.
        XCTAssertFalse(out.contains("CustomScheme"))
        XCTAssertFalse(out.contains("rawsecret"))
        XCTAssertTrue(out.contains("Authorization: [REDACTED], next=ok"))
        XCTAssertFalse(out.contains("sid=abc"))
        XCTAssertTrue(out.contains("Cookie: [REDACTED]; theme=dark"))

        // Proxy URL authority bounded and redacted up to last '@'.
        XCTAssertFalse(out.contains("alice:p@ss"))
        XCTAssertTrue(out.contains("proxy=http://[REDACTED]@<IP-6>:7890/path?x=a@b"))

        // User paths: case-insensitive POSIX, delimiter preservation, JSON-escaped Windows.
        XCTAssertTrue(out.contains("/users/<user>/docs"))
        XCTAssertTrue(out.contains("(path=/home/<user>)"))
        XCTAssertTrue(out.contains(#"C:\\Users\\<user>\\AppData"#))
        XCTAssertFalse(out.contains("alice"))
        XCTAssertFalse(out.contains("bob"))
        XCTAssertFalse(out.contains("Alice"))

        // Punycode and IDN domains are pseudonymized.
        XCTAssertFalse(out.contains("xn--p1ai-test.xn--p1ai"))
        XCTAssertFalse(out.contains("пример.рф"))
        XCTAssertTrue(out.contains("<DOMAIN-1>"))
        XCTAssertTrue(out.contains("<DOMAIN-2>"))

        // exportPublicDiagnosticsJSON redacts logs and verdicts and sets schema_version.
        let verdict = DiagnosticsService.makeVerdict(
            code: .ok,
            controlOK: true,
            hint: "user=/Users/roman token=supersecret123"
        )
        let text = DiagnosticsService.exportPublicDiagnosticsJSON(
            verdicts: [verdict],
            logs: [
                RedactedLogEntry(category: "auth", message: "Authorization: CustomScheme topsecret"),
                RedactedLogEntry(category: "probe", message: "host=youtube.com ip=203.0.113.10")
            ]
        )
        XCTAssertFalse(text.contains("roman"))
        XCTAssertFalse(text.contains("supersecret123"))
        XCTAssertFalse(text.contains("topsecret"))
        XCTAssertFalse(text.contains("youtube.com"))
        XCTAssertFalse(text.contains("203.0.113.10"))
        let data = try XCTUnwrap(text.data(using: .utf8))
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(obj["schema_version"] as? Int, 1)
    }
}
