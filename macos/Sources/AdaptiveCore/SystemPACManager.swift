import Foundation

public struct AutoProxyState: Equatable, Sendable {
    public let url: String
    public let enabled: Bool

    public init(url: String, enabled: Bool) {
        self.url = url
        self.enabled = enabled
    }
}

public enum SystemProxyLiveStatus: Equatable, Sendable {
    case activeOnOwnProxy(serviceName: String)
    case hijackedByForeignProxy(serviceName: String, endpoint: String)
    case disabled(serviceName: String)
    case unavailable
}

public struct SystemPACRollbackRecord: Codable, Sendable, Equatable {
    public let serviceName: String
    public let wasEnabled: Bool
    public let previousURL: String
    public let appliedURL: String
    public let previousWebProxyEnabled: Bool
    public let previousSecureWebProxyEnabled: Bool
    public let previousSocksProxyEnabled: Bool
    public let managedHTTPProxy: Bool

    public init(
        serviceName: String,
        wasEnabled: Bool,
        previousURL: String,
        appliedURL: String,
        previousWebProxyEnabled: Bool = false,
        previousSecureWebProxyEnabled: Bool = false,
        previousSocksProxyEnabled: Bool = false,
        managedHTTPProxy: Bool = false
    ) {
        self.serviceName = serviceName
        self.wasEnabled = wasEnabled
        self.previousURL = previousURL
        self.appliedURL = appliedURL
        self.previousWebProxyEnabled = previousWebProxyEnabled
        self.previousSecureWebProxyEnabled = previousSecureWebProxyEnabled
        self.previousSocksProxyEnabled = previousSocksProxyEnabled
        self.managedHTTPProxy = managedHTTPProxy
    }

    private enum CodingKeys: String, CodingKey {
        case serviceName
        case wasEnabled
        case previousURL
        case appliedURL
        case previousWebProxyEnabled
        case previousSecureWebProxyEnabled
        case previousSocksProxyEnabled
        case managedHTTPProxy
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        serviceName = try container.decode(String.self, forKey: .serviceName)
        wasEnabled = try container.decode(Bool.self, forKey: .wasEnabled)
        previousURL = try container.decode(String.self, forKey: .previousURL)
        appliedURL = try container.decode(String.self, forKey: .appliedURL)
        previousWebProxyEnabled = try container.decodeIfPresent(Bool.self, forKey: .previousWebProxyEnabled) ?? false
        previousSecureWebProxyEnabled = try container.decodeIfPresent(Bool.self, forKey: .previousSecureWebProxyEnabled) ?? false
        previousSocksProxyEnabled = try container.decodeIfPresent(Bool.self, forKey: .previousSocksProxyEnabled) ?? false
        managedHTTPProxy = try container.decodeIfPresent(Bool.self, forKey: .managedHTTPProxy) ?? false
    }
}

public enum SystemPACError: Error, LocalizedError, Sendable, Equatable {
    case noActiveService
    case conflictingProxyActive(String)
    case invalidPACURL
    case commandFailed(String)

    public var errorDescription: String? {
        switch self {
        case .noActiveService:
            return "Не найдена активная сетевая служба для интерфейса"
        case .conflictingProxyActive(let endpoint):
            return "Обнаружен активный ручной прокси (\(endpoint)). Сначала отключите его (например, в Clash Verge)"
        case .invalidPACURL:
            return "Некорректный локальный адрес PAC-файла"
        case .commandFailed(let detail):
            return "Ошибка networksetup: \(detail)"
        }
    }
}

public struct SystemPACManager: Sendable {
    public let rollbackFileURL: URL

    public init(rollbackFileURL: URL = SystemPACManager.defaultRollbackFileURL()) {
        self.rollbackFileURL = rollbackFileURL
    }

    public static func defaultRollbackFileURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("AdaptiveDPI", isDirectory: true)
            .appendingPathComponent("pac-rollback.json")
    }

    // MARK: - Pure parsers

    public static func parseServiceName(orderOutput: String, device: String) -> String? {
        var currentService: String?
        let targetDeviceToken = "Device: \(device))"

        for rawLine in orderOutput.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }

            if line.hasPrefix("(*)") || line.hasPrefix("*") {
                currentService = nil
                continue
            }

            if line.hasPrefix("("), !line.hasPrefix("(Hardware Port:") {
                if let closeIdx = line.firstIndex(of: ")") {
                    let indexPart = line[line.index(after: line.startIndex)..<closeIdx]
                    if !indexPart.isEmpty, indexPart.allSatisfy(\.isNumber) {
                        let name = line[line.index(after: closeIdx)...].trimmingCharacters(in: .whitespaces)
                        currentService = name.isEmpty ? nil : name
                        continue
                    }
                }
            }

            if line.hasPrefix("(Hardware Port:"), line.hasSuffix(targetDeviceToken) {
                if let service = currentService {
                    return service
                }
            }
        }
        return nil
    }

    public static func parseDefaultRouteInterface(routeOutput: String) -> String? {
        for rawLine in routeOutput.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("interface:") else { continue }
            let value = line.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { return nil }
            let hasInvalidChar = value.unicodeScalars.contains {
                CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0)
            }
            guard !hasInvalidChar else { return nil }
            return value
        }
        return nil
    }

    public static func parseFirstActiveEthernetOrWiFiService(orderOutput: String) -> String? {
        var currentService: String?

        for rawLine in orderOutput.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }

            if line.hasPrefix("(*)") || line.hasPrefix("*") {
                currentService = nil
                continue
            }

            if line.hasPrefix("("), !line.hasPrefix("(Hardware Port:") {
                if let closeIdx = line.firstIndex(of: ")") {
                    let indexPart = line[line.index(after: line.startIndex)..<closeIdx]
                    if !indexPart.isEmpty, indexPart.allSatisfy(\.isNumber) {
                        let name = line[line.index(after: closeIdx)...].trimmingCharacters(in: .whitespaces)
                        currentService = name.isEmpty ? nil : name
                        continue
                    }
                }
            }

            if line.hasPrefix("(Hardware Port:"),
               let deviceRange = line.range(of: "Device: "),
               let closeIdx = line[deviceRange.upperBound...].firstIndex(of: ")") {
                let device = line[deviceRange.upperBound..<closeIdx].trimmingCharacters(in: .whitespaces)
                if device.hasPrefix("en"), let service = currentService {
                    return service
                }
            }
        }
        return nil
    }

    public static func parseAutoProxyState(output: String) -> AutoProxyState {
        var url = ""
        var enabled = false

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("URL:") {
                let value = line.dropFirst("URL:".count).trimmingCharacters(in: .whitespaces)
                url = (value == "(null)") ? "" : value
            } else if line.hasPrefix("Enabled:") {
                let value = line.dropFirst("Enabled:".count).trimmingCharacters(in: .whitespaces).lowercased()
                enabled = (value == "yes")
            }
        }

        return AutoProxyState(url: url, enabled: enabled)
    }

    public static func parseManualProxyConflict(output: String) -> String? {
        var enabled = false
        var server = ""
        var port = ""

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Enabled:") {
                let value = line.dropFirst("Enabled:".count).trimmingCharacters(in: .whitespaces).lowercased()
                enabled = (value == "yes")
            } else if line.hasPrefix("Server:") {
                server = line.dropFirst("Server:".count).trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("Port:") {
                port = line.dropFirst("Port:".count).trimmingCharacters(in: .whitespaces)
            }
        }

        guard enabled, !server.isEmpty else { return nil }
        return port.isEmpty ? server : "\(server):\(port)"
    }

    public static func evaluateLiveProxyStatus(
        serviceName: String,
        ownPort: UInt16,
        webOutput: String,
        secureWebOutput: String,
        socksOutput: String
    ) -> SystemProxyLiveStatus {
        let ownEndpoint = "127.0.0.1:\(ownPort)"
        let web = parseManualProxyConflict(output: webOutput)
        let secure = parseManualProxyConflict(output: secureWebOutput)
        let socks = parseManualProxyConflict(output: socksOutput)

        for candidate in [web, secure, socks] {
            if let foreign = candidate, foreign != ownEndpoint {
                return .hijackedByForeignProxy(serviceName: serviceName, endpoint: foreign)
            }
        }

        if web == ownEndpoint && secure == ownEndpoint {
            return .activeOnOwnProxy(serviceName: serviceName)
        }

        return .disabled(serviceName: serviceName)
    }

    public static func isValidLocalPACURL(_ url: String) -> Bool {
        guard !url.isEmpty else { return false }
        let hasInvalidChar = url.unicodeScalars.contains {
            CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0)
        }
        guard !hasInvalidChar else { return false }

        let prefix = "http://127.0.0.1:"
        let suffix = "/adaptivedpi.pac"
        guard url.hasPrefix(prefix), url.hasSuffix(suffix) else { return false }
        guard url.count > prefix.count + suffix.count else { return false }

        let start = url.index(url.startIndex, offsetBy: prefix.count)
        let end = url.index(url.endIndex, offsetBy: -suffix.count)
        let portSlice = url[start..<end]
        guard !portSlice.isEmpty, portSlice.allSatisfy({ $0.isASCII && $0.isNumber }) else { return false }
        guard let port = Int(portSlice), (1...65535).contains(port) else { return false }
        return true
    }

    // MARK: - State management

    public func hasPendingRollback() -> Bool {
        FileManager.default.fileExists(atPath: rollbackFileURL.path)
    }

    public func enableSystemPAC(pacURL: String, device: String? = nil) throws -> String {
        guard Self.isValidLocalPACURL(pacURL) else {
            throw SystemPACError.invalidPACURL
        }

        let targetDevice = device ?? detectActiveInterface()
        let orderOutput = try runNetworkSetup(["-listnetworkserviceorder"])
        let resolvedService = Self.parseServiceName(orderOutput: orderOutput, device: targetDevice)
            ?? (device == nil
                ? (Self.parseServiceName(orderOutput: orderOutput, device: "en0")
                    ?? Self.parseFirstActiveEthernetOrWiFiService(orderOutput: orderOutput))
                : nil)
        guard let serviceName = resolvedService else {
            throw SystemPACError.noActiveService
        }

        let conflictFlags = ["-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"]
        for flag in conflictFlags {
            let output = try runNetworkSetup([flag, serviceName])
            if let conflict = Self.parseManualProxyConflict(output: output) {
                throw SystemPACError.conflictingProxyActive(conflict)
            }
        }

        let currentOutput = try runNetworkSetup(["-getautoproxyurl", serviceName])
        let currentState = Self.parseAutoProxyState(output: currentOutput)

        let record = SystemPACRollbackRecord(
            serviceName: serviceName,
            wasEnabled: currentState.enabled,
            previousURL: currentState.url,
            appliedURL: pacURL
        )
        try saveRollbackRecord(record)

        do {
            _ = try runNetworkSetup(["-setautoproxyurl", serviceName, pacURL])
            _ = try runNetworkSetup(["-setautoproxystate", serviceName, "on"])
        } catch {
            try? FileManager.default.removeItem(at: rollbackFileURL)
            throw SystemPACError.commandFailed(error.localizedDescription)
        }

        return serviceName
    }

    public func enableSystemHTTPProxy(port: UInt16, device: String? = nil, overrideForeignProxy: Bool = false) throws -> String {
        let targetDevice = device ?? detectActiveInterface()
        let orderOutput = try runNetworkSetup(["-listnetworkserviceorder"])
        let resolvedService = Self.parseServiceName(orderOutput: orderOutput, device: targetDevice)
            ?? (device == nil
                ? (Self.parseServiceName(orderOutput: orderOutput, device: "en0")
                    ?? Self.parseFirstActiveEthernetOrWiFiService(orderOutput: orderOutput))
                : nil)
        guard let serviceName = resolvedService else {
            throw SystemPACError.noActiveService
        }

        let ownEndpoint = "127.0.0.1:\(port)"
        let webOutput = try runNetworkSetup(["-getwebproxy", serviceName])
        let webConflict = Self.parseManualProxyConflict(output: webOutput)
        if !overrideForeignProxy, let webConflict, webConflict != ownEndpoint {
            throw SystemPACError.conflictingProxyActive(webConflict)
        }

        let secureWebOutput = try runNetworkSetup(["-getsecurewebproxy", serviceName])
        let secureWebConflict = Self.parseManualProxyConflict(output: secureWebOutput)
        if !overrideForeignProxy, let secureWebConflict, secureWebConflict != ownEndpoint {
            throw SystemPACError.conflictingProxyActive(secureWebConflict)
        }

        let socksOutput = try runNetworkSetup(["-getsocksfirewallproxy", serviceName])
        let socksConflict = Self.parseManualProxyConflict(output: socksOutput)
        if !overrideForeignProxy, let socksConflict, socksConflict != ownEndpoint {
            throw SystemPACError.conflictingProxyActive(socksConflict)
        }

        let currentOutput = try runNetworkSetup(["-getautoproxyurl", serviceName])
        let currentState = Self.parseAutoProxyState(output: currentOutput)

        let record = SystemPACRollbackRecord(
            serviceName: serviceName,
            wasEnabled: currentState.enabled,
            previousURL: currentState.url,
            appliedURL: "http://\(ownEndpoint)",
            previousWebProxyEnabled: webConflict != nil && webConflict != ownEndpoint,
            previousSecureWebProxyEnabled: secureWebConflict != nil && secureWebConflict != ownEndpoint,
            previousSocksProxyEnabled: socksConflict != nil && socksConflict != ownEndpoint,
            managedHTTPProxy: true
        )
        try saveRollbackRecord(record)

        do {
            _ = try runNetworkSetup(["-setwebproxy", serviceName, "127.0.0.1", String(port)])
            _ = try runNetworkSetup(["-setsecurewebproxy", serviceName, "127.0.0.1", String(port)])
            _ = try runNetworkSetup(["-setsocksfirewallproxy", serviceName, "127.0.0.1", String(port)])
            _ = try runNetworkSetup([
                "-setproxybypassdomains", serviceName,
                "127.0.0.1", "localhost", "*.local",
                "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"
            ])
        } catch {
            try? FileManager.default.removeItem(at: rollbackFileURL)
            throw SystemPACError.commandFailed(error.localizedDescription)
        }

        return serviceName
    }

    public func inspectSystemHTTPProxyStatus(ownPort: UInt16, device: String? = nil) -> SystemProxyLiveStatus {
        do {
            let targetDevice = device ?? detectActiveInterface()
            let orderOutput = try runNetworkSetup(["-listnetworkserviceorder"])
            let resolvedService = Self.parseServiceName(orderOutput: orderOutput, device: targetDevice)
                ?? (device == nil
                    ? (Self.parseServiceName(orderOutput: orderOutput, device: "en0")
                        ?? Self.parseFirstActiveEthernetOrWiFiService(orderOutput: orderOutput))
                    : nil)
            guard let serviceName = resolvedService else {
                return .unavailable
            }

            let webOutput = try runNetworkSetup(["-getwebproxy", serviceName])
            let secureWebOutput = try runNetworkSetup(["-getsecurewebproxy", serviceName])
            let socksOutput = try runNetworkSetup(["-getsocksfirewallproxy", serviceName])

            return Self.evaluateLiveProxyStatus(
                serviceName: serviceName,
                ownPort: ownPort,
                webOutput: webOutput,
                secureWebOutput: secureWebOutput,
                socksOutput: socksOutput
            )
        } catch {
            return .unavailable
        }
    }

    public func restoreSystemPAC() throws {
        guard FileManager.default.fileExists(atPath: rollbackFileURL.path) else {
            return
        }

        let data = try Data(contentsOf: rollbackFileURL)
        let record = try JSONDecoder().decode(SystemPACRollbackRecord.self, from: data)

        if record.managedHTTPProxy {
            if !record.previousWebProxyEnabled {
                _ = try runNetworkSetup(["-setwebproxystate", record.serviceName, "off"])
            }
            if !record.previousSecureWebProxyEnabled {
                _ = try runNetworkSetup(["-setsecurewebproxystate", record.serviceName, "off"])
            }
            if !record.previousSocksProxyEnabled {
                _ = try runNetworkSetup(["-setsocksfirewallproxystate", record.serviceName, "off"])
            }
        } else if record.wasEnabled && !record.previousURL.isEmpty {
            _ = try runNetworkSetup(["-setautoproxyurl", record.serviceName, record.previousURL])
            _ = try runNetworkSetup(["-setautoproxystate", record.serviceName, "on"])
        } else {
            _ = try runNetworkSetup(["-setautoproxystate", record.serviceName, "off"])
        }

        try FileManager.default.removeItem(at: rollbackFileURL)
    }

    // MARK: - Helpers

    private func saveRollbackRecord(_ record: SystemPACRollbackRecord) throws {
        let dir = rollbackFileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(record)
        try data.write(to: rollbackFileURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: rollbackFileURL.path)
    }

    public func detectActiveInterface() -> String {
        guard let output = try? runProcess(executablePath: "/sbin/route", arguments: ["-n", "get", "default"]) else {
            return "en0"
        }
        return Self.parseDefaultRouteInterface(routeOutput: output) ?? "en0"
    }

    private func runNetworkSetup(_ arguments: [String]) throws -> String {
        try runProcess(executablePath: "/usr/sbin/networksetup", arguments: arguments)
    }

    private func runProcess(executablePath: String, arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        do {
            try process.run()
        } catch {
            throw SystemPACError.commandFailed(error.localizedDescription)
        }

        let stdoutBox = PipeDataBox()
        let stdoutHandle = stdoutPipe.fileHandleForReading
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            stdoutBox.data = stdoutHandle.readDataToEndOfFile()
            group.leave()
        }
        let stderrData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        group.wait()
        process.waitUntilExit()

        let stdoutData = stdoutBox.data
        let stdoutText = String(data: stdoutData, encoding: .utf8) ?? ""
        let stderrText = String(data: stderrData, encoding: .utf8) ?? ""

        guard process.terminationStatus == 0 else {
            let detail = stderrText.trimmingCharacters(in: .whitespacesAndNewlines)
            let fallback = stdoutText.trimmingCharacters(in: .whitespacesAndNewlines)
            let message = !detail.isEmpty ? detail : (!fallback.isEmpty ? fallback : "exit code \(process.terminationStatus)")
            throw SystemPACError.commandFailed(message)
        }

        return stdoutText
    }
}

private final class PipeDataBox: @unchecked Sendable {
    var data = Data()
}
