import Darwin
import Foundation
import os

/// Lightweight DNS-over-HTTPS (DoH) resolver for hosts whose ISP DNS responses
/// may be poisoned or sinkholed. Uses an ephemeral `URLSession` with an empty
/// proxy dictionary so queries never loop back through the local or system proxy.
public final class DoHResolver: Sendable {
    private struct DoHResponse: Decodable {
        let Answer: [DoHAnswer]?
    }

    private struct DoHAnswer: Decodable {
        let type: Int
        let data: String
    }

    private struct CacheEntry: Sendable {
        let ip: String
        let expiresAt: Date
    }

    private static let cacheTTLSeconds: TimeInterval = 600.0
    private static let maxCacheEntries = 256
    private static let endpoints: [String] = [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query"
    ]

    private let cache = OSAllocatedUnfairLock<[String: CacheEntry]>(initialState: [:])
    private let session: URLSession

    public init() {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [:]
        config.timeoutIntervalForRequest = 2.5
        config.timeoutIntervalForResource = 2.5
        self.session = URLSession(configuration: config)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    private static func normalizeHost(_ host: String) -> String {
        var normalized = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while normalized.hasSuffix(".") {
            normalized.removeLast()
        }
        return normalized
    }

    /// Returns `true` when `host` is pinned to DoH resolution.
    public static func isDNSPinnedHost(_ host: String) -> Bool {
        let normalized = normalizeHost(host)
        return normalized == "tr.rbxcdn.com"
            || normalized == "yt3.ggpht.com"
            || normalized.hasSuffix(".rbxcdn.com")
            || normalized == "instagram.com"
            || normalized.hasSuffix(".instagram.com")
            || normalized == "cdninstagram.com"
            || normalized.hasSuffix(".cdninstagram.com")
            || normalized == "fbcdn.net"
            || normalized.hasSuffix(".fbcdn.net")
            || normalized == "soundcloud.com"
            || normalized.hasSuffix(".soundcloud.com")
            || normalized == "sndcdn.com"
            || normalized.hasSuffix(".sndcdn.com")
    }

    /// Parses a DoH JSON response and returns deduplicated, globally routable IPv4 literals.
    public static func parseDoHJSONIPv4s(_ data: Data) -> [String] {
        guard let decoded = try? JSONDecoder().decode(DoHResponse.self, from: data),
              let answers = decoded.Answer else {
            return []
        }
        var seen = Set<String>()
        var result: [String] = []
        for entry in answers where entry.type == 1 {
            let trimmed = entry.data.trimmingCharacters(in: .whitespacesAndNewlines)
            var addr = in_addr()
            guard trimmed.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else {
                continue
            }
            guard !ProxyTargetGuard.isBlockedHost(trimmed, allowLoopbackForTests: false) else {
                continue
            }
            if seen.insert(trimmed).inserted {
                result.append(trimmed)
            }
        }
        return result
    }

    /// Resolves a pinned host to a validated public IPv4 literal via DoH.
    /// Must only be called on a background queue (e.g. `dnsQueue`), never on the main thread.
    /// Fails open by returning `nil` on error so callers can fall back to system DNS.
    public func resolvePinnedIPv4(for host: String) -> String? {
        let normalized = Self.normalizeHost(host)
        guard Self.isDNSPinnedHost(normalized) else {
            return nil
        }

        let now = Date()
        let cachedIP: String? = cache.withLock { entries in
            guard let entry = entries[normalized], entry.expiresAt > now else {
                return nil
            }
            return entry.ip
        }
        if let cachedIP {
            return cachedIP
        }

        for endpoint in Self.endpoints {
            guard var components = URLComponents(string: endpoint) else { continue }
            components.queryItems = [
                URLQueryItem(name: "name", value: normalized),
                URLQueryItem(name: "type", value: "A")
            ]
            guard let url = components.url else { continue }

            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 2.5)
            request.setValue("application/dns-json", forHTTPHeaderField: "Accept")

            let semaphore = DispatchSemaphore(value: 0)
            let dataBox = OSAllocatedUnfairLock<Data?>(initialState: nil)

            let task = session.dataTask(with: request) { data, response, error in
                defer { semaphore.signal() }
                guard error == nil,
                      let http = response as? HTTPURLResponse,
                      http.statusCode == 200,
                      let data,
                      !data.isEmpty else {
                    return
                }
                dataBox.withLock { $0 = data }
            }
            task.resume()
            if semaphore.wait(timeout: .now() + 3.0) == .timedOut {
                task.cancel()
                continue
            }

            let responseData = dataBox.withLock { $0 }
            guard let responseData else { continue }
            let ips = Self.parseDoHJSONIPv4s(responseData)
            if let first = ips.first {
                let expiry = Date().addingTimeInterval(Self.cacheTTLSeconds)
                cache.withLock { entries in
                    if entries[normalized] == nil && entries.count >= Self.maxCacheEntries {
                        let now = Date()
                        entries = entries.filter { $0.value.expiresAt > now }
                        if entries.count >= Self.maxCacheEntries,
                           let oldestKey = entries.min(by: { $0.value.expiresAt < $1.value.expiresAt })?.key {
                            entries.removeValue(forKey: oldestKey)
                        }
                    }
                    entries[normalized] = CacheEntry(ip: first, expiresAt: expiry)
                }
                return first
            }
        }

        return nil
    }
}
