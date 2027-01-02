import Foundation

/// Read-only status entry for one target service card in the macOS app.
public struct ServiceStatusItem: Identifiable, Sendable, Equatable {
    public let id: String
    public let name: String
    public let sampleHost: String
    public let tcpScope: String
    public let udpScope: String
    public let policyReason: String
    public let honestNote: String

    public init(
        id: String,
        name: String,
        sampleHost: String,
        tcpScope: String,
        udpScope: String,
        policyReason: String,
        honestNote: String
    ) {
        self.id = id
        self.name = name
        self.sampleHost = sampleHost
        self.tcpScope = tcpScope
        self.udpScope = udpScope
        self.policyReason = policyReason
        self.honestNote = honestNote
    }
}

/// Redaction-safe local event entry (never stores hostnames, IPs, or payloads).
public struct RedactedLogEntry: Identifiable, Sendable, Equatable {
    public let id = UUID()
    public let timestamp: Date
    public let category: String
    public let message: String

    public init(category: String, message: String, timestamp: Date = Date()) {
        self.category = category
        self.message = message
        self.timestamp = timestamp
    }
}

/// One read-only doctor check row.
public struct DoctorCheck: Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let status: String
    public let detail: String

    public init(id: String, title: String, status: String, detail: String) {
        self.id = id
        self.title = title
        self.status = status
        self.detail = detail
    }
}

/// Provides honest, read-only diagnostics and the default service matrix.
public enum DiagnosticsService {
    public static func defaultServices(evaluate: (String) -> RustPolicy.Reason) -> [ServiceStatusItem] {
        let defs: [(id: String, name: String, host: String, tcp: String, udp: String, note: String)] = [
            (
                "youtube", "YouTube", "www.youtube.com",
                "Только direct / passthrough", "QUIC/UDP не модифицируется",
                "Пакетные WinDivert-стратегии недоступны на macOS flow API."
            ),
            (
                "discord", "Discord", "discord.com",
                "Web/TLS direct", "Voice UDP не поддерживается",
                "Голосовой UDP требует отдельной проверки и не объявлен рабочим."
            ),
            (
                "roblox", "Roblox", "www.roblox.com",
                "Web/API direct", "Игровой UDP не поддерживается",
                "Игровой контур UDP не перехватывается локальным CONNECT-прокси."
            ),
            (
                "roblox-studio", "Roblox Studio", "create.roblox.com",
                "Web/API direct", "Не проверялось",
                "Доступность Studio требует отдельного реального теста."
            ),
            (
                "github", "GitHub", "github.com",
                "Только direct / passthrough", "Не требуется",
                "Без TLS MITM и подмены сертификатов."
            )
        ]
        return defs.map { item in
            let reason = evaluate(item.host)
            let label: String
            switch reason {
            case .direct: label = "direct"
            case .unmatched: label = "unmatched (direct)"
            case .excluded: label = "excluded (direct)"
            case .unsupported: label = "unsupported → direct"
            case .invalid: label = "invalid"
            }
            return ServiceStatusItem(
                id: item.id,
                name: item.name,
                sampleHost: item.host,
                tcpScope: item.tcp,
                udpScope: item.udp,
                policyReason: label,
                honestNote: item.note
            )
        }
    }

    public static func runDoctor(
        extensionState: SystemExtensionState,
        proxyState: LocalProxyServer.State,
        pathSnapshot: PathSnapshot?,
        activeGeneration: UInt64
    ) -> [DoctorCheck] {
        let proxyText: String
        let proxyDetail: String
        switch proxyState {
        case .listening(let port):
            proxyText = "PASS"
            proxyDetail = "127.0.0.1:\(port) (opt-in)"
        case .starting:
            proxyText = "WAIT"
            proxyDetail = "Запускается"
        case .stopped:
            proxyText = "IDLE"
            proxyDetail = "Остановлен"
        case .failed(let message):
            proxyText = "FAIL"
            proxyDetail = message
        }

        let pathText: String
        let pathDetail: String
        if let pathSnapshot {
            pathText = pathSnapshot.satisfied ? "PASS" : "WARN"
            pathDetail = "\(pathSnapshot.interfaceKind), IPv4:\(pathSnapshot.supportsIPv4 ? "yes" : "no"), IPv6:\(pathSnapshot.supportsIPv6 ? "yes" : "no")"
        } else {
            pathText = "NOT TESTED"
            pathDetail = "Снимок сети ещё не получен"
        }

        return [
            DoctorCheck(
                id: "signing",
                title: "Подпись Network Extension",
                status: extensionState.isTransparentReady ? "PASS" : "BLOCKED",
                detail: extensionState.shortLabel
            ),
            DoctorCheck(
                id: "local-proxy",
                title: "Локальный Opt-In Proxy",
                status: proxyText,
                detail: proxyDetail
            ),
            DoctorCheck(
                id: "policy-gen",
                title: "Поколение правил Rust",
                status: activeGeneration > 0 ? "PASS" : "FAIL",
                detail: "generation=\(activeGeneration)"
            ),
            DoctorCheck(
                id: "network-path",
                title: "Сетевой путь (read-only)",
                status: pathText,
                detail: pathDetail
            ),
            DoctorCheck(
                id: "tls-mitm",
                title: "TLS MITM / корневые сертификаты",
                status: "PASS",
                detail: "Отключено по архитектуре (без расшифровки TLS)"
            )
        ]
    }

    // MARK: - B01 Granular Diagnosis Schema

    /// Schema version matching `crates/adpi-cli/src/commands/diagnose.rs` (`DIAGNOSE_SCHEMA_VERSION`).
    public static let diagnosisSchemaVersion: Int = 1

    /// Classifies certainty for a verdict code given control-site reachability.
    /// `likelyDPI` is strictly gated on `controlOK == true`.
    public static func certainty(for code: DiagnosisCode, controlOK: Bool) -> DiagnosisCertainty {
        switch code {
        case .ok:
            return .confirmedOK
        case .dnsBlocked, .tlsFailed:
            return controlOK ? .likelyDPI : .observedFailure
        case .tcpRefused, .tcpTimeout, .tcpReset, .tcpUnreachable:
            return .observedFailure
        case .nxdomain, .inconclusive:
            return .inconclusive
        }
    }

    /// Builds a structured verdict matching the shared JSON schema (`schema_version: 1`).
    public static func makeVerdict(
        code: DiagnosisCode,
        controlOK: Bool,
        hint: String
    ) -> DiagnosisVerdict {
        DiagnosisVerdict(
            schemaVersion: diagnosisSchemaVersion,
            verdict: code,
            outcomeClass: code,
            certainty: certainty(for: code, controlOK: controlOK),
            hint: hint
        )
    }

    // MARK: - B03 Public Report Redaction

    /// Default allowlisted control domains kept readable in public diagnostic reports.
    public static let defaultAllowlistDomains: Set<String> = ["example.com"]

    /// Sanitizes free-form diagnostic text for safe public sharing (GitHub Issues).
    public static func sanitizePublicReport(
        _ input: String,
        allowlistDomains: Set<String> = defaultAllowlistDomains
    ) -> String {
        var sanitizer = PublicReportSanitizer(allowlistDomains: allowlistDomains)
        return sanitizer.sanitize(input)
    }

    /// Encodes a public-safe diagnostics JSON report with `"schema_version": 1`.
    public static func exportPublicDiagnosticsJSON(
        verdicts: [DiagnosisVerdict],
        logs: [RedactedLogEntry] = [],
        allowlistDomains: Set<String> = defaultAllowlistDomains
    ) -> String {
        var sanitizer = PublicReportSanitizer(allowlistDomains: allowlistDomains)
        let sanitizedVerdicts = verdicts.map { entry in
            DiagnosisVerdict(
                schemaVersion: diagnosisSchemaVersion,
                verdict: entry.verdict,
                outcomeClass: entry.outcomeClass,
                certainty: entry.certainty,
                hint: sanitizer.sanitize(entry.hint)
            )
        }
        let sanitizedLogs = logs.map { entry in
            PublicLogEntry(
                category: sanitizer.sanitize(entry.category),
                message: sanitizer.sanitize(entry.message)
            )
        }
        let report = PublicDiagnosticsReport(
            schemaVersion: diagnosisSchemaVersion,
            verdicts: sanitizedVerdicts,
            logs: sanitizedLogs
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(report),
              let json = String(data: data, encoding: .utf8) else {
            return "{\"schema_version\":\(diagnosisSchemaVersion),\"verdicts\":[],\"logs\":[]}"
        }
        return json
    }
}

/// Granular diagnosis verdict codes synced with `crates/adpi-cli/src/commands/diagnose.rs`.
public enum DiagnosisCode: String, Sendable, Codable, Equatable {
    case ok = "ok"
    case nxdomain = "nxdomain"
    case dnsBlocked = "dns_blocked"
    case tcpRefused = "tcp_refused"
    case tcpReset = "tcp_reset"
    case tcpTimeout = "tcp_timeout"
    case tcpUnreachable = "tcp_unreachable"
    case tlsFailed = "tls_failed"
    case inconclusive = "inconclusive"
}

/// Certainty classification synced with `certainty_for_verdict` in `diagnose.rs`.
public enum DiagnosisCertainty: String, Sendable, Codable, Equatable {
    case confirmedOK = "confirmed_ok"
    case likelyDPI = "likely_dpi"
    case observedFailure = "observed_failure"
    case inconclusive = "inconclusive"
}

/// Structured diagnosis verdict payload matching the CLI JSON contract (`schema_version: 1`).
public struct DiagnosisVerdict: Sendable, Codable, Equatable {
    public let schemaVersion: Int
    public let verdict: DiagnosisCode
    public let outcomeClass: DiagnosisCode
    public let certainty: DiagnosisCertainty
    public let hint: String

    public init(
        schemaVersion: Int = DiagnosticsService.diagnosisSchemaVersion,
        verdict: DiagnosisCode,
        outcomeClass: DiagnosisCode,
        certainty: DiagnosisCertainty,
        hint: String
    ) {
        self.schemaVersion = schemaVersion
        self.verdict = verdict
        self.outcomeClass = outcomeClass
        self.certainty = certainty
        self.hint = hint
    }

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case verdict
        case outcomeClass = "outcome_class"
        case certainty
        case hint
    }
}

private struct PublicLogEntry: Sendable, Codable, Equatable {
    let category: String
    let message: String
}

private struct PublicDiagnosticsReport: Sendable, Codable, Equatable {
    let schemaVersion: Int
    let verdicts: [DiagnosisVerdict]
    let logs: [PublicLogEntry]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case verdicts
        case logs
    }
}

/// Stateful public-report sanitizer synced with `crates/adpi-model/src/redact.rs` (`SanitizeMode::Public`).
///
/// Preserves deterministic `<IP-N>` and `<DOMAIN-N>` aliases within a single report,
/// masks secrets/tokens/credentials, and redacts `/Users/<user>` and `/home/<user>` home paths.
public struct PublicReportSanitizer: Sendable {
    public static let redactedMarker = "[REDACTED]"
    public static let userMarker = "<user>"

    private static let secretKeys: Set<String> = [
        "token", "secret", "password", "passwd", "passphrase", "pwd",
        "api_key", "api-key", "apikey", "x-api-key",
        "access_token", "refresh_token", "id_token", "client_secret",
        "authorization", "proxy-authorization", "proxy_authorization", "proxyauthorization",
        "credential", "private_key", "private-key",
        "cookie", "set-cookie", "session"
    ]

    private static let nonDomainTLDs: Set<String> = [
        "log", "toml", "yaml", "yml", "json", "txt", "exe", "dll", "ps1", "psm1", "md", "rs",
        "swift", "sys", "bak", "cfg", "ini", "conf", "xml", "csv", "tmp", "lock", "cat", "inf",
        "pdb", "zip", "tar", "gz", "7z", "png", "jpg", "jpeg", "svg", "ico", "html", "css",
        "js", "ts", "tsx", "jsx", "map", "ipv4", "ipv6", "status", "verdict", "error", "ok",
        "ms", "enabled", "state", "mode", "code", "hint", "name", "label", "summary", "path",
        "file", "dir", "key", "val", "value", "len", "raw", "count", "total", "bytes"
    ]

    private static let githubTokenPrefixes = [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"
    ]

    private static let ipRegex = try! NSRegularExpression(
        pattern: #"(?<![A-Za-z0-9_.])(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})(?:%[A-Za-z0-9._-]+)?)(?![A-Za-z0-9_])"#
    )
    private static let domainRegex = try! NSRegularExpression(
        pattern: #"<(?:user|host|share|DOMAIN-\d+|IP-\d+)>|[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?)+"#
    )
    private static let proxyURLRegex = try! NSRegularExpression(
        pattern: #"(?i)([a-z][a-z0-9+.-]*://)([^/\s?#"')]+)@"#
    )
    private static let bearerBasicTokenRegex = try! NSRegularExpression(
        pattern: #"(?i)(?<![A-Za-z0-9_])(bearer|basic|token)\s+([^\s"',;)}]+)"#
    )
    private static let githubTokenRegex: NSRegularExpression = {
        let prefixAlt = githubTokenPrefixes.joined(separator: "|")
        return try! NSRegularExpression(pattern: "(?<![A-Za-z0-9_])(?:\(prefixAlt))[A-Za-z0-9_]{16,}")
    }()
    private static let keyValueKeyRegex = try! NSRegularExpression(
        pattern: #"(?i)(?<![A-Za-z0-9_-])(["']?)([A-Za-z][A-Za-z0-9_-]*)\1(\s*[:=]\s*)"#
    )
    private static let posixUserPathRegex = try! NSRegularExpression(
        pattern: #"(?i)(/{1,2}(?:Users|home)/{1,2})[^/\s"'\\:;)}\],|]+"#
    )
    private static let winUserPathRegex = try! NSRegularExpression(
        pattern: #"(?i)(\\{1,2}(?:Users|home)\\{1,2})[^\\\s"'/:;)}\],|]+"#
    )

    private var ipMap: [String: String] = [:]
    private var ipCounter: Int = 0
    private var domainMap: [String: String] = [:]
    private var domainCounter: Int = 0
    private var allowlistDomains: Set<String>

    public init(allowlistDomains: Set<String> = DiagnosticsService.defaultAllowlistDomains) {
        self.allowlistDomains = Set(allowlistDomains.map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "."))
                .lowercased()
        }.filter { !$0.isEmpty })
    }

    public mutating func allowDomain(_ domain: String) {
        let normalized = domain
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
        if !normalized.isEmpty {
            allowlistDomains.insert(normalized)
        }
    }

    public mutating func sanitize(_ input: String) -> String {
        let lines = input.split(separator: "\n", omittingEmptySubsequences: false)
        return lines.map { rawLine in
            var s = String(rawLine)
            s = Self.redactProxyURLs(s)
            s = Self.redactBearerAndBasicTokens(s)
            s = Self.redactKeyValues(s)
            s = Self.redactGitHubTokens(s)
            s = Self.redactUserPaths(s)
            s = pseudonymizeIPs(s)
            s = pseudonymizeDomains(s)
            return s
        }.joined(separator: "\n")
    }

    public mutating func sanitizeDomain(_ domain: String) -> String {
        let trimmed = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let normalized = trimmed
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            .lowercased()
        if allowlistDomains.contains(normalized) {
            return trimmed
        }
        return domainPseudonym(for: normalized)
    }

    private mutating func ipPseudonym(for key: String) -> String {
        if let existing = ipMap[key] {
            return existing
        }
        ipCounter += 1
        let alias = "<IP-\(ipCounter)>"
        ipMap[key] = alias
        return alias
    }

    private mutating func domainPseudonym(for key: String) -> String {
        if let existing = domainMap[key] {
            return existing
        }
        domainCounter += 1
        let alias = "<DOMAIN-\(domainCounter)>"
        domainMap[key] = alias
        return alias
    }

    private static func isPreservedIPv4(_ octets: [UInt8]) -> Bool {
        guard octets.count == 4 else { return false }
        let a = octets[0]
        let b = octets[1]
        if a == 127 { return true } // loopback
        if octets == [0, 0, 0, 0] { return true } // unspecified
        if octets == [255, 255, 255, 255] { return true } // broadcast
        if a >= 224 && a <= 239 { return true } // multicast
        if a == 169 && b == 254 { return true } // link-local
        return false
    }

    private static func parseIPv4Octets(_ token: String) -> [UInt8]? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let value = UInt8(part) else {
                return nil
            }
            if part.count > 1 && part.first == "0" {
                return nil
            }
            octets.append(value)
        }
        return octets
    }

    private static func parseIPv6Hextets(_ part: Substring, allowIPv4Tail: Bool = false) -> [UInt16]? {
        guard !part.isEmpty else { return [] }
        let groups = part.split(separator: ":", omittingEmptySubsequences: false)
        var hextets: [UInt16] = []
        hextets.reserveCapacity(groups.count + 1)
        for (idx, group) in groups.enumerated() {
            if allowIPv4Tail && idx == groups.count - 1 && group.contains(".") {
                guard let octets = parseIPv4Octets(String(group)) else { return nil }
                hextets.append((UInt16(octets[0]) << 8) | UInt16(octets[1]))
                hextets.append((UInt16(octets[2]) << 8) | UInt16(octets[3]))
                continue
            }
            guard !group.isEmpty, group.count <= 4,
                  group.allSatisfy({ $0.isASCII && $0.isHexDigit }),
                  let value = UInt16(group, radix: 16) else {
                return nil
            }
            hextets.append(value)
        }
        return hextets
    }

    private static func parseIPv6Bytes(_ token: String) -> [UInt8]? {
        var address = token
        if let percentIdx = address.firstIndex(of: "%") {
            let zone = address[address.index(after: percentIdx)...]
            guard !zone.isEmpty else { return nil }
            address = String(address[..<percentIdx])
        }
        guard address.contains(":") else { return nil }
        let doubleColonParts = address.components(separatedBy: "::")
        guard doubleColonParts.count == 1 || doubleColonParts.count == 2 else { return nil }

        let hextets: [UInt16]
        if doubleColonParts.count == 2 {
            guard let left = parseIPv6Hextets(Substring(doubleColonParts[0]), allowIPv4Tail: false),
                  let right = parseIPv6Hextets(Substring(doubleColonParts[1]), allowIPv4Tail: true),
                  left.count + right.count < 8 else {
                return nil
            }
            hextets = left + Array(repeating: 0, count: 8 - left.count - right.count) + right
        } else {
            guard let full = parseIPv6Hextets(Substring(doubleColonParts[0]), allowIPv4Tail: true),
                  full.count == 8 else {
                return nil
            }
            hextets = full
        }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(16)
        for word in hextets {
            bytes.append(UInt8(word >> 8))
            bytes.append(UInt8(word & 0xff))
        }
        return bytes
    }

    private static func isPreservedIPv6(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return false }
        if bytes.allSatisfy({ $0 == 0 }) { return true } // unspecified ::
        if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return true } // loopback ::1
        if bytes[0] == 0xff { return true } // multicast ff00::/8
        // Link-local fe80::/10 or site-local fec0::/10.
        if bytes[0] == 0xfe && ((bytes[1] & 0xc0) == 0x80 || (bytes[1] & 0xc0) == 0xc0) {
            return true
        }
        return false
    }

    private static func canonicalIPv6Key(_ bytes: [UInt8]) -> String {
        var groups: [String] = []
        groups.reserveCapacity(8)
        for i in stride(from: 0, to: 16, by: 2) {
            let word = (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
            groups.append(String(word, radix: 16))
        }
        return groups.joined(separator: ":")
    }

    private mutating func pseudonymizeIPs(_ line: String) -> String {
        let ns = line as NSString
        let matches = Self.ipRegex.matches(in: line, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return line }

        var result = ""
        var lastEnd = 0
        for match in matches {
            let range = match.range
            if range.location > lastEnd {
                result += ns.substring(with: NSRange(location: lastEnd, length: range.location - lastEnd))
            }
            let token = ns.substring(with: range)
            if let octets = Self.parseIPv4Octets(token) {
                if Self.isPreservedIPv4(octets) {
                    result += token
                } else {
                    result += ipPseudonym(for: token)
                }
            } else if let ipv6Bytes = Self.parseIPv6Bytes(token) {
                if Self.isPreservedIPv6(ipv6Bytes) {
                    result += token
                } else {
                    result += ipPseudonym(for: Self.canonicalIPv6Key(ipv6Bytes))
                }
            } else {
                result += token
            }
            lastEnd = range.location + range.length
        }
        if lastEnd < ns.length {
            result += ns.substring(with: NSRange(location: lastEnd, length: ns.length - lastEnd))
        }
        return result
    }

    private static func isValidTLD(_ tld: String) -> Bool {
        if tld.count >= 2, tld.count <= 24, tld.allSatisfy({ $0.isLetter }) {
            return true
        }
        let lower = tld.lowercased()
        if lower.hasPrefix("xn--") {
            let rest = lower.dropFirst(4)
            return !rest.isEmpty
                && rest.last != "-"
                && rest.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })
        }
        return false
    }

    private static func isDomainLike(_ token: String) -> Bool {
        let trimmed = token.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard trimmed.contains("."), !trimmed.contains("..") else { return false }
        let labels = trimmed.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63 else { return false }
            guard label.first != "-", label.last != "-" else { return false }
            guard label.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" }) else { return false }
        }
        let tld = String(labels.last!)
        guard isValidTLD(tld) else { return false }
        if nonDomainTLDs.contains(tld.lowercased()) { return false }
        return labels.dropLast().contains { label in
            label.contains { $0.isLetter }
        }
    }

    private mutating func pseudonymizeDomains(_ line: String) -> String {
        let ns = line as NSString
        let matches = Self.domainRegex.matches(in: line, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return line }

        var result = ""
        var lastEnd = 0
        for match in matches {
            let range = match.range
            if range.location > lastEnd {
                result += ns.substring(with: NSRange(location: lastEnd, length: range.location - lastEnd))
            }
            let token = ns.substring(with: range)
            if token.hasPrefix("<"), token.hasSuffix(">") {
                result += token
            } else if Self.isDomainLike(token) {
                let normalized = token.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
                if allowlistDomains.contains(normalized) {
                    result += token
                } else {
                    result += domainPseudonym(for: normalized)
                }
            } else {
                result += token
            }
            lastEnd = range.location + range.length
        }
        if lastEnd < ns.length {
            result += ns.substring(with: NSRange(location: lastEnd, length: ns.length - lastEnd))
        }
        return result
    }

    private static func redactProxyURLs(_ line: String) -> String {
        Self.proxyURLRegex.stringByReplacingMatches(
            in: line,
            range: NSRange(location: 0, length: (line as NSString).length),
            withTemplate: "$1\(redactedMarker)@"
        )
    }

    private static func redactBearerAndBasicTokens(_ line: String) -> String {
        let ns = line as NSString
        let matches = Self.bearerBasicTokenRegex.matches(in: line, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return line }

        var result = ""
        var lastEnd = 0
        for match in matches {
            let range = match.range
            if range.location > lastEnd {
                result += ns.substring(with: NSRange(location: lastEnd, length: range.location - lastEnd))
            }
            let scheme = ns.substring(with: match.range(at: 1))
            let token = ns.substring(with: match.range(at: 2))
            let lowerScheme = scheme.lowercased()
            let shouldRedact: Bool
            if lowerScheme == "bearer" {
                shouldRedact = !token.isEmpty
            } else {
                let hasTokenChar = token.contains(where: { ch in
                    ch.isASCII && (ch.isNumber || "._-+/=".contains(ch))
                })
                shouldRedact = token.count >= 8 && hasTokenChar
            }
            if shouldRedact {
                result += "\(scheme) \(redactedMarker)"
            } else {
                result += ns.substring(with: range)
            }
            lastEnd = range.location + range.length
        }
        if lastEnd < ns.length {
            result += ns.substring(with: NSRange(location: lastEnd, length: ns.length - lastEnd))
        }
        return result
    }

    private static func redactGitHubTokens(_ line: String) -> String {
        Self.githubTokenRegex.stringByReplacingMatches(
            in: line,
            range: NSRange(location: 0, length: (line as NSString).length),
            withTemplate: redactedMarker
        )
    }

    private static func isSecretKey(_ lowerKey: String) -> Bool {
        secretKeys.contains { lowerKey.contains($0) }
    }

    private static func isAuthHeaderKey(_ lowerKey: String) -> Bool {
        lowerKey.contains("authorization") || lowerKey.contains("cookie")
    }

    private static func findKeyValueEnd(in ns: NSString, from start: Int, isAuthHeader: Bool) -> (end: Int, quote: unichar?, closed: Bool) {
        guard start < ns.length else { return (start, nil, false) }
        let first = ns.character(at: start)
        if first == 0x22 || first == 0x27 { // '"' or "'"
            var i = start + 1
            var escaped = false
            while i < ns.length {
                let ch = ns.character(at: i)
                if escaped {
                    escaped = false
                } else if ch == 0x5C { // '\'
                    escaped = true
                } else if ch == first {
                    return (i + 1, first, true)
                }
                i += 1
            }
            return (ns.length, first, false)
        }

        let stopChars = CharacterSet(charactersIn: isAuthHeader ? ",;)}]&" : " \t\r\n,;)}]&\"'")
        var i = start
        while i < ns.length {
            let code = ns.character(at: i)
            if let scalar = UnicodeScalar(code), stopChars.contains(scalar) {
                break
            }
            i += 1
        }
        return (i, nil, false)
    }

    private static func redactKeyValues(_ line: String) -> String {
        let ns = line as NSString
        let matches = Self.keyValueKeyRegex.matches(in: line, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return line }

        var result = ""
        var lastEnd = 0
        for match in matches {
            let range = match.range
            if range.location < lastEnd {
                continue
            }
            let key = ns.substring(with: match.range(at: 2))
            let lowerKey = key.lowercased()
            guard isSecretKey(lowerKey) else {
                continue
            }
            if range.location > lastEnd {
                result += ns.substring(with: NSRange(location: lastEnd, length: range.location - lastEnd))
            }
            result += ns.substring(with: range)
            let valStart = range.location + range.length
            let (valEnd, quote, closed) = findKeyValueEnd(
                in: ns,
                from: valStart,
                isAuthHeader: isAuthHeaderKey(lowerKey)
            )
            if let quote, let scalar = UnicodeScalar(quote) {
                let q = String(scalar)
                result += q + redactedMarker + (closed ? q : "")
            } else if valEnd > valStart {
                result += redactedMarker
            }
            lastEnd = valEnd
        }
        if lastEnd < ns.length {
            result += ns.substring(with: NSRange(location: lastEnd, length: ns.length - lastEnd))
        }
        return result
    }

    private static func redactUserPaths(_ line: String) -> String {
        var s = Self.posixUserPathRegex.stringByReplacingMatches(
            in: line,
            range: NSRange(location: 0, length: (line as NSString).length),
            withTemplate: "$1\(userMarker)"
        )
        s = Self.winUserPathRegex.stringByReplacingMatches(
            in: s,
            range: NSRange(location: 0, length: (s as NSString).length),
            withTemplate: "$1\(userMarker)"
        )
        return s
    }
}
