import CFNetwork
import Foundation

public struct CustomServiceItem: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let name: String
    public let host: String
    public let isBuiltIn: Bool

    public init(id: String? = nil, name: String, host: String, isBuiltIn: Bool = false) {
        self.id = id ?? host
        self.name = name
        self.host = host
        self.isBuiltIn = isBuiltIn
    }
}

public enum ServiceProbeStatus: Sendable, Equatable {
    case unchecked
    case checking
    case workingViaAdaptive(ms: Int)
    case workingDirect(ms: Int)
    case needsTier1OrVPN(detail: String)
}

public enum ServiceProbe {
    public static func normalizeHost(from input: String) -> String? {
        var host = input
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()

        if host.hasPrefix("https://") {
            host.removeFirst("https://".count)
        } else if host.hasPrefix("http://") {
            host.removeFirst("http://".count)
        }

        if let cutoff = host.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
            host = String(host[..<cutoff])
        }

        if let colon = host.lastIndex(of: ":") {
            let portPart = host[host.index(after: colon)...]
            if !portPart.isEmpty && portPart.allSatisfy({ $0.isASCII && $0.isNumber }) {
                host = String(host[..<colon])
            } else {
                return nil
            }
        }

        while host.hasSuffix(".") {
            host.removeLast()
        }

        guard !host.isEmpty,
              !host.contains(" "),
              host.contains(".") else {
            return nil
        }

        let isValidCharset = host.unicodeScalars.allSatisfy { scalar in
            let v = scalar.value
            return (v >= 0x61 && v <= 0x7A) // a-z
                || (v >= 0x30 && v <= 0x39) // 0-9
                || v == 0x2D                // -
                || v == 0x2E                // .
        }
        guard isValidCharset else { return nil }

        guard !ProxyTargetGuard.isBlockedHost(host, allowLoopbackForTests: false) else {
            return nil
        }

        return host
    }

    public static func probeHTTPS(
        host: String,
        proxyPort: UInt16?,
        timeoutSeconds: TimeInterval = 4.0
    ) async -> (ok: Bool, elapsedMS: UInt64, bytes: UInt64, statusCode: Int?) {
        guard let url = URL(string: "https://\(host)/") else {
            return (false, 0, 0, nil)
        }

        let config = URLSessionConfiguration.ephemeral
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = timeoutSeconds
        config.timeoutIntervalForResource = timeoutSeconds
        config.httpShouldSetCookies = false

        if let port = proxyPort {
            config.connectionProxyDictionary = [
                kCFNetworkProxiesHTTPEnable as String: true,
                kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
                kCFNetworkProxiesHTTPPort as String: Int(port),
                kCFNetworkProxiesHTTPSEnable as String: true,
                kCFNetworkProxiesHTTPSProxy as String: "127.0.0.1",
                kCFNetworkProxiesHTTPSPort as String: Int(port)
            ]
        } else {
            config.connectionProxyDictionary = [:]
        }

        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.httpMethod = "HEAD"

        let start = DispatchTime.now().uptimeNanoseconds
        do {
            let (data, response) = try await session.data(for: request)
            let elapsedMS = (DispatchTime.now().uptimeNanoseconds &- start) / 1_000_000
            if let http = response as? HTTPURLResponse {
                return (true, elapsedMS, UInt64(max(0, data.count)), http.statusCode)
            }
            return (false, elapsedMS, UInt64(max(0, data.count)), nil)
        } catch {
            let elapsedMS = (DispatchTime.now().uptimeNanoseconds &- start) / 1_000_000
            return (false, elapsedMS, 0, nil)
        }
    }
}
