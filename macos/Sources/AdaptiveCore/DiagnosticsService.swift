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
}
