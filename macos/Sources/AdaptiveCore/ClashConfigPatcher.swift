import Darwin
import Foundation

public struct ClashPatchResult: Sendable, Equatable {
    public let patchedYAML: String
    public let fallbackGroup: String
    public let addedProxies: Int
    public let updatedRules: Int
    public let alreadyPatched: Bool

    public init(
        patchedYAML: String,
        fallbackGroup: String,
        addedProxies: Int,
        updatedRules: Int,
        alreadyPatched: Bool
    ) {
        self.patchedYAML = patchedYAML
        self.fallbackGroup = fallbackGroup
        self.addedProxies = addedProxies
        self.updatedRules = updatedRules
        self.alreadyPatched = alreadyPatched
    }
}

public enum ClashPatchError: Error, LocalizedError, Sendable, Equatable {
    case fileTooLarge
    case missingProxiesSection
    case missingProxyGroupsSection
    case missingRulesSection

    public var errorDescription: String? {
        switch self {
        case .fileTooLarge:
            return "Файл конфигурации Clash слишком большой (превышен лимит 2 МБ)"
        case .missingProxiesSection:
            return "В конфигурации отсутствует верхнеуровневая секция proxies:"
        case .missingProxyGroupsSection:
            return "В конфигурации отсутствует верхнеуровневая секция proxy-groups:"
        case .missingRulesSection:
            return "В конфигурации отсутствует верхнеуровневая секция rules:"
        }
    }
}

public enum ClashConfigPatcher {
    public static let maxInputBytes = 2 * 1024 * 1024
    public static let adaptiveGroupName = "🛡️ AdaptiveDPI"
    public static let tier1ProxyName = "⚡ AdaptiveDPI"
    public static let tier0ProxyName = "⚡ AdaptiveDPI (Tier 0)"

    private static let defaultFallbackGroup = "🚀 Proxy"

    private static let targetRules: [(type: String, domain: String)] = [
        ("DOMAIN-SUFFIX", "roblox.com"),
        ("DOMAIN-SUFFIX", "rbxcdn.com"),
        ("DOMAIN-SUFFIX", "rbx.com"),
        ("DOMAIN", "roblox-api.arkoselabs.com"),
        ("DOMAIN-SUFFIX", "discord.com"),
        ("DOMAIN-SUFFIX", "discord.gg"),
        ("DOMAIN-SUFFIX", "discord.co"),
        ("DOMAIN-SUFFIX", "discordcdn.com"),
        ("DOMAIN-SUFFIX", "discordstatus.com"),
        ("DOMAIN-SUFFIX", "discordapp.com"),
        ("DOMAIN-SUFFIX", "discordapp.net"),
        ("DOMAIN-SUFFIX", "discord.media"),
        ("DOMAIN-SUFFIX", "x.com"),
        ("DOMAIN-SUFFIX", "twitter.com"),
        ("DOMAIN", "t.co"),
        ("DOMAIN-SUFFIX", "twimg.com"),
        ("DOMAIN-SUFFIX", "github.com"),
        ("DOMAIN-SUFFIX", "githubusercontent.com"),
        ("DOMAIN-SUFFIX", "githubassets.com")
    ]

    private struct SectionRange {
        let headerIndex: Int
        let bodyStart: Int
        let endExclusive: Int
    }

    private struct RuleKey: Hashable {
        let type: String
        let domain: String
    }

    private struct GroupInfo {
        let name: String
        var type: String?
    }

    public static func normalizeExtraDomains(_ extraDomains: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []

        for raw in extraDomains {
            var host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if host.hasPrefix("*.") {
                host = String(host.dropFirst(2))
            }
            while host.hasSuffix(".") {
                host.removeLast()
            }
            guard !host.isEmpty,
                  host.contains("."),
                  !host.hasPrefix("."),
                  !host.contains(where: { $0.isWhitespace }),
                  !host.contains("/"),
                  !host.contains(":") else {
                continue
            }
            var v4 = in_addr()
            if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
                continue
            }
            if ProxyTargetGuard.isIPv6Literal(host) {
                continue
            }

            let coveredByBuiltin = targetRules.contains { rule in
                let builtin = rule.domain.lowercased()
                switch rule.type.uppercased() {
                case "DOMAIN-SUFFIX":
                    return host == builtin || host.hasSuffix("." + builtin)
                case "DOMAIN":
                    return host == builtin
                default:
                    return false
                }
            }
            guard !coveredByBuiltin, seen.insert(host).inserted else {
                continue
            }
            result.append(host)
        }

        return result
    }

    private static func combinedTargetRules(extraDomains: [String]) -> [(type: String, domain: String)] {
        let extras = normalizeExtraDomains(extraDomains).map { (type: "DOMAIN-SUFFIX", domain: $0) }
        return targetRules + extras
    }

    public static func snippet(
        tier1Port: UInt16 = 10810,
        tier0Port: UInt16 = 10808,
        extraDomains: [String] = []
    ) -> String {
        var lines: [String] = ["proxies:"]
        lines.append(contentsOf: buildLocalSOCKS5ProxyLines(name: tier1ProxyName, port: tier1Port))
        lines.append(contentsOf: buildLocalSOCKS5ProxyLines(name: tier0ProxyName, port: tier0Port))
        lines.append("")
        lines.append("proxy-groups:")
        lines.append(contentsOf: buildAdaptiveGroupLines(fallbackGroup: defaultFallbackGroup))
        lines.append("")
        lines.append("rules:")
        for rule in combinedTargetRules(extraDomains: extraDomains) {
            lines.append("  - '\(rule.type),\(rule.domain),\(escapeSingleQuoted(adaptiveGroupName))'")
        }
        return lines.joined(separator: "\n")
    }

    public static func patch(
        _ yaml: String,
        tier1Port: UInt16 = 10810,
        tier0Port: UInt16 = 10808,
        extraDomains: [String] = []
    ) throws -> ClashPatchResult {
        guard yaml.utf8.count <= maxInputBytes else {
            throw ClashPatchError.fileTooLarge
        }

        let lineEnding = yaml.contains("\r\n") ? "\r\n" : "\n"
        var lines = yaml.components(separatedBy: "\n").map { raw -> String in
            raw.hasSuffix("\r") ? String(raw.dropLast()) : raw
        }

        guard let proxiesSection = findTopLevelSection(named: "proxies", in: lines) else {
            throw ClashPatchError.missingProxiesSection
        }
        guard let groupsSection = findTopLevelSection(named: "proxy-groups", in: lines) else {
            throw ClashPatchError.missingProxyGroupsSection
        }
        guard let rulesSection = findTopLevelSection(named: "rules", in: lines) else {
            throw ClashPatchError.missingRulesSection
        }

        let fallbackGroup = detectFallbackGroup(in: lines, section: groupsSection)

        let existingProxyNames = collectItemNames(in: lines, section: proxiesSection)
        let needsTier1 = !existingProxyNames.contains(tier1ProxyName)
        let needsTier0 = !existingProxyNames.contains(tier0ProxyName)

        let existingGroupNames = collectItemNames(in: lines, section: groupsSection)
        let needsGroup = !existingGroupNames.contains(adaptiveGroupName)

        // Apply mutations bottom-to-top so earlier section indices stay valid.
        let orderedEdits: [(headerIndex: Int, kind: String)] = [
            (rulesSection.headerIndex, "rules"),
            (groupsSection.headerIndex, "proxy-groups"),
            (proxiesSection.headerIndex, "proxies")
        ].sorted { $0.headerIndex > $1.headerIndex }

        let activeRules = combinedTargetRules(extraDomains: extraDomains)
        var addedProxies = 0
        var addedGroup = false
        var updatedRules = 0

        for edit in orderedEdits {
            switch edit.kind {
            case "rules":
                guard let currentRulesSection = findTopLevelSection(named: "rules", in: lines) else {
                    continue
                }
                updatedRules = patchRules(in: &lines, section: currentRulesSection, rules: activeRules)
            case "proxy-groups":
                if needsGroup,
                   let currentGroupsSection = findTopLevelSection(named: "proxy-groups", in: lines) {
                    let groupLines = buildAdaptiveGroupLines(fallbackGroup: fallbackGroup)
                    lines.insert(contentsOf: groupLines, at: currentGroupsSection.bodyStart)
                    addedGroup = true
                }
            case "proxies":
                if (needsTier1 || needsTier0),
                   let currentProxiesSection = findTopLevelSection(named: "proxies", in: lines) {
                    var proxyLines: [String] = []
                    if needsTier1 {
                        proxyLines.append(contentsOf: buildLocalSOCKS5ProxyLines(name: tier1ProxyName, port: tier1Port))
                        addedProxies += 1
                    }
                    if needsTier0 {
                        proxyLines.append(contentsOf: buildLocalSOCKS5ProxyLines(name: tier0ProxyName, port: tier0Port))
                        addedProxies += 1
                    }
                    lines.insert(contentsOf: proxyLines, at: currentProxiesSection.bodyStart)
                }
            default:
                break
            }
        }

        let alreadyPatched = (addedProxies == 0 && !addedGroup && updatedRules == 0)
        return ClashPatchResult(
            patchedYAML: lines.joined(separator: lineEnding),
            fallbackGroup: fallbackGroup,
            addedProxies: addedProxies,
            updatedRules: updatedRules,
            alreadyPatched: alreadyPatched
        )
    }

    // MARK: - Section & Field Helpers

    private static func findTopLevelSection(named key: String, in lines: [String]) -> SectionRange? {
        let prefix = key + ":"
        guard let headerIndex = lines.firstIndex(where: { line in
            guard line.hasPrefix(prefix) else { return false }
            let rest = line.dropFirst(prefix.count).trimmingCharacters(in: .whitespaces)
            return rest.isEmpty || rest.hasPrefix("#")
        }) else {
            return nil
        }

        let bodyStart = headerIndex + 1
        var endExclusive = lines.count
        var index = bodyStart
        while index < lines.count {
            let line = lines[index]
            if isTopLevelKeyLine(line) {
                endExclusive = index
                break
            }
            index += 1
        }
        return SectionRange(headerIndex: headerIndex, bodyStart: bodyStart, endExclusive: endExclusive)
    }

    private static func isTopLevelKeyLine(_ line: String) -> Bool {
        guard let first = line.first else { return false }
        if first == " " || first == "\t" || first == "#" || first == "-" {
            return false
        }
        return line.contains(":")
    }

    private static func collectItemNames(in lines: [String], section: SectionRange) -> Set<String> {
        var names: Set<String> = []
        for idx in section.bodyStart..<section.endExclusive {
            if let name = extractYAMLFieldValue(named: "name", from: lines[idx]) {
                names.insert(name)
            }
        }
        return names
    }

    private static func detectFallbackGroup(in lines: [String], section: SectionRange) -> String {
        var groups: [GroupInfo] = []
        var current: GroupInfo?

        for idx in section.bodyStart..<section.endExclusive {
            let line = lines[idx]
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") {
                continue
            }

            if trimmed.hasPrefix("-") {
                if let existing = current {
                    groups.append(existing)
                    current = nil
                }
                if let name = extractYAMLFieldValue(named: "name", from: line) {
                    current = GroupInfo(name: name, type: extractYAMLFieldValue(named: "type", from: line))
                }
                continue
            }

            if var active = current {
                if active.type == nil, let typeValue = extractYAMLFieldValue(named: "type", from: line) {
                    active.type = typeValue
                    current = active
                }
            }
        }

        if let existing = current {
            groups.append(existing)
        }

        let candidates = groups.filter { $0.name != adaptiveGroupName }
        if let rocketProxy = candidates.first(where: { $0.name == defaultFallbackGroup }) {
            return rocketProxy.name
        }
        if let firstSelect = candidates.first(where: { $0.type?.lowercased() == "select" }) {
            return firstSelect.name
        }
        if let firstGroup = candidates.first {
            return firstGroup.name
        }
        return defaultFallbackGroup
    }

    private static func extractYAMLFieldValue(named field: String, from line: String) -> String? {
        var trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("#") || trimmed.isEmpty {
            return nil
        }
        if trimmed.hasPrefix("- ") {
            trimmed = String(trimmed.dropFirst(2)).trimmingCharacters(in: .whitespaces)
        }
        let prefix = field + ":"
        guard trimmed.hasPrefix(prefix) else {
            return nil
        }
        let rawValue = trimmed.dropFirst(prefix.count).trimmingCharacters(in: .whitespaces)
        guard !rawValue.isEmpty else { return nil }
        return unquoteYAMLValue(String(rawValue))
    }

    private static func unquoteYAMLValue(_ raw: String) -> String {
        if raw.hasPrefix("'") {
            var result = ""
            let chars = Array(raw.dropFirst())
            var i = 0
            while i < chars.count {
                if chars[i] == "'" {
                    if i + 1 < chars.count, chars[i + 1] == "'" {
                        result.append("'")
                        i += 2
                        continue
                    }
                    break
                }
                result.append(chars[i])
                i += 1
            }
            return result
        }

        if raw.hasPrefix("\"") {
            var result = ""
            let chars = Array(raw.dropFirst())
            var i = 0
            while i < chars.count {
                let ch = chars[i]
                if ch == "\\" && i + 1 < chars.count {
                    result.append(chars[i + 1])
                    i += 2
                    continue
                }
                if ch == "\"" {
                    break
                }
                result.append(ch)
                i += 1
            }
            return result
        }

        // Unquoted scalar: strip inline comment preceded by whitespace.
        if let commentRange = raw.range(of: " #") {
            return raw[..<commentRange.lowerBound].trimmingCharacters(in: .whitespaces)
        }
        return raw.trimmingCharacters(in: .whitespaces)
    }

    private static func escapeSingleQuoted(_ value: String) -> String {
        value.replacingOccurrences(of: "'", with: "''")
    }

    // MARK: - YAML Builders

    private static func buildLocalSOCKS5ProxyLines(name: String, port: UInt16) -> [String] {
        [
            "  - name: '\(escapeSingleQuoted(name))'",
            "    type: 'socks5'",
            "    server: '127.0.0.1'",
            "    port: \(port)",
            "    udp: false"
        ]
    }

    private static func buildAdaptiveGroupLines(fallbackGroup: String) -> [String] {
        [
            "  - name: '\(escapeSingleQuoted(adaptiveGroupName))'",
            "    type: 'fallback'",
            "    proxies:",
            "      - '\(escapeSingleQuoted(tier1ProxyName))'",
            "      - '\(escapeSingleQuoted(tier0ProxyName))'",
            "      - '\(escapeSingleQuoted(fallbackGroup))'",
            "    url: 'https://cp.cloudflare.com/generate_204'",
            "    interval: 30",
            "    timeout: 3000",
            "    max-failed-times: 2",
            "    lazy: false"
        ]
    }

    // MARK: - Rules Patching

    private static func patchRules(
        in lines: inout [String],
        section: SectionRange,
        rules: [(type: String, domain: String)]
    ) -> Int {
        let targetKeys = Set(rules.map { RuleKey(type: $0.type.uppercased(), domain: $0.domain.lowercased()) })
        var existingKeys: Set<RuleKey> = []
        var firstMatchIndex: Int?
        var updatedCount = 0

        for idx in section.bodyStart..<section.endExclusive {
            let line = lines[idx]
            guard let parsed = parseRuleLine(line) else { continue }

            let upperType = parsed.parts[0].trimmingCharacters(in: .whitespaces).uppercased()
            if upperType == "MATCH" {
                if firstMatchIndex == nil {
                    firstMatchIndex = idx
                }
                continue
            }

            guard parsed.parts.count >= 3 else { continue }
            let domain = parsed.parts[1].trimmingCharacters(in: .whitespaces).lowercased()
            let key = RuleKey(type: upperType, domain: domain)

            guard targetKeys.contains(key) else { continue }
            existingKeys.insert(key)

            let target = parsed.parts[2].trimmingCharacters(in: .whitespaces)
            if target.uppercased() == "DIRECT" {
                var newParts = parsed.parts
                newParts[2] = adaptiveGroupName
                let newBody = newParts.joined(separator: ",")
                let quotedBody: String
                switch parsed.quote {
                case .single:
                    quotedBody = "'\(escapeSingleQuoted(newBody))'"
                case .double:
                    quotedBody = "\"\(newBody.replacingOccurrences(of: "\"", with: "\\\""))\""
                case .none:
                    quotedBody = newBody
                }
                lines[idx] = "\(parsed.prefix)\(quotedBody)\(parsed.suffix)"
                updatedCount += 1
            }
        }

        var missingLines: [String] = []
        for rule in rules {
            let key = RuleKey(type: rule.type.uppercased(), domain: rule.domain.lowercased())
            if !existingKeys.contains(key) {
                missingLines.append("  - '\(rule.type),\(rule.domain),\(escapeSingleQuoted(adaptiveGroupName))'")
            }
        }

        if !missingLines.isEmpty {
            let insertIndex: Int
            if let matchIdx = firstMatchIndex {
                insertIndex = matchIdx
            } else {
                var end = section.endExclusive
                while end > section.bodyStart && lines[end - 1].trimmingCharacters(in: .whitespaces).isEmpty {
                    end -= 1
                }
                insertIndex = end
            }
            lines.insert(contentsOf: missingLines, at: insertIndex)
            updatedCount += missingLines.count
        }

        return updatedCount
    }

    private enum RuleQuote {
        case none
        case single
        case double
    }

    private struct ParsedRuleLine {
        let prefix: String
        let quote: RuleQuote
        let parts: [String]
        let suffix: String
    }

    private static func parseRuleLine(_ line: String) -> ParsedRuleLine? {
        let chars = Array(line)
        var i = 0
        while i < chars.count && (chars[i] == " " || chars[i] == "\t") {
            i += 1
        }
        guard i < chars.count, chars[i] == "-" else { return nil }
        i += 1
        guard i < chars.count, chars[i] == " " || chars[i] == "\t" else { return nil }
        while i < chars.count && (chars[i] == " " || chars[i] == "\t") {
            i += 1
        }
        guard i < chars.count, chars[i] != "#" else { return nil }

        let prefix = String(chars[0..<i])
        let quote: RuleQuote
        let body: String
        let suffix: String

        if chars[i] == "'" {
            quote = .single
            var value = ""
            var j = i + 1
            var closed = false
            while j < chars.count {
                if chars[j] == "'" {
                    if j + 1 < chars.count && chars[j + 1] == "'" {
                        value.append("'")
                        j += 2
                        continue
                    }
                    closed = true
                    j += 1
                    break
                }
                value.append(chars[j])
                j += 1
            }
            guard closed else { return nil }
            body = value
            suffix = String(chars[j..<chars.count])
        } else if chars[i] == "\"" {
            quote = .double
            var value = ""
            var j = i + 1
            var closed = false
            while j < chars.count {
                if chars[j] == "\\" && j + 1 < chars.count {
                    value.append(chars[j + 1])
                    j += 2
                    continue
                }
                if chars[j] == "\"" {
                    closed = true
                    j += 1
                    break
                }
                value.append(chars[j])
                j += 1
            }
            guard closed else { return nil }
            body = value
            suffix = String(chars[j..<chars.count])
        } else {
            quote = .none
            let rest = String(chars[i..<chars.count])
            if let commentRange = rest.range(of: " #") {
                let rawBody = String(rest[..<commentRange.lowerBound])
                let trimmedBody = rawBody.replacingOccurrences(of: "\\s+$", with: "", options: .regularExpression)
                let trailingWS = String(rawBody.dropFirst(trimmedBody.count))
                body = trimmedBody
                suffix = trailingWS + String(rest[commentRange.lowerBound...])
            } else {
                let trimmedBody = rest.replacingOccurrences(of: "\\s+$", with: "", options: .regularExpression)
                body = trimmedBody
                suffix = String(rest.dropFirst(trimmedBody.count))
            }
        }

        let parts = body.components(separatedBy: ",")
        return ParsedRuleLine(prefix: prefix, quote: quote, parts: parts, suffix: suffix)
    }
}
