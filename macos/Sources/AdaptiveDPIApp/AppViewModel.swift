import AdaptiveCore
import AppKit
import Darwin
import Foundation
import Observation
import ServiceManagement
import UniformTypeIdentifiers

private final class ExclusionSnapshotBox: @unchecked Sendable {
    private let lock = NSLock()
    private var patterns: Set<String> = []

    func update(_ next: [String]) {
        lock.lock()
        patterns = Set(next.map { $0.lowercased() })
        lock.unlock()
    }

    func evaluate(_ host: String) -> RustPolicy.Reason {
        let lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty, !lower.contains(" ") else { return .invalid }
        lock.lock()
        let copy = patterns
        lock.unlock()
        if copy.contains(lower) { return .excluded }
        for pattern in copy where pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(1)) // ".example.com"
            if lower.hasSuffix(suffix) && lower.count > suffix.count {
                return .excluded
            }
        }
        return .direct
    }
}

@MainActor
@Observable
final class AppViewModel {
    enum Tab: String, CaseIterable, Identifiable {
        case dashboard = "Обзор"
        case clash = "Clash Verge"
        case services = "Сервисы"
        case diagnostics = "Диагностика"
        case rules = "Правила"
        case logs = "Журнал и метрики"

        var id: String { rawValue }
        var icon: String {
            switch self {
            case .dashboard: "shield.lefthalf.filled"
            case .clash: "arrow.triangle.branch"
            case .services: "square.grid.2x2"
            case .diagnostics: "stethoscope"
            case .rules: "slider.horizontal.3"
            case .logs: "chart.bar.xaxis"
            }
        }
    }

    enum OperationMode: String, CaseIterable, Identifiable {
        case standalone = "Самостоятельно"
        case clashVerge = "С Clash Verge"

        var id: String { rawValue }
    }

    var selectedTab: Tab = .dashboard
    var operationMode: OperationMode = .standalone
    var proxyPortText: String = "10808"
    var pacPortText: String = "10809"
    var tier1ProxyActive: Bool = false
    var tier1ProbeNote: String = ""
    var useTier1InPAC: Bool = true
    var isStartingTier1: Bool = false
    var autoStartTier1WithProxy: Bool = (UserDefaults.standard.object(forKey: "AdaptiveDPI.autoStartTier1WithProxy") as? Bool) ?? true
    var hostsPinActive: Bool = false
    var hostsPinStatusNote: String = ""
    var isCleaningHostsPin: Bool = false
    var clashPatchStatus: String = ""
    var clashPatchError: String? = nil
    let tier1Port: UInt16 = 10810
    var adaptiveModeEnabled: Bool = true
    var selectedStrategy: MacFlowStrategy = .tlsRecMidSLD
    var pacURLString: String { "http://127.0.0.1:\(pacPortText)/adaptivedpi.pac" }
    var braveLaunchCommand: String {
        "open -na \"Brave Browser\" --args --proxy-pac-url=\"http://127.0.0.1:\(pacPortText)/adaptivedpi.pac\" --disable-quic"
    }
    var loadedRulesSource: String = "fallback"
    var proxyState: LocalProxyServer.State = .stopped
    var pacState: PACServer.State = .stopped
    var extensionLifecycle = SystemExtensionLifecycle(hasValidSigningIdentity: false)
    var pathSnapshot: PathSnapshot?
    var metrics: MetricsSnapshot?
    var capabilities: CapabilitiesReport?
    var services: [ServiceStatusItem] = []
    struct ServicePack: Identifiable, Sendable {
        let id: String
        let name: String
        let subtitle: String
        let domains: [String]
    }

    static let builtInServicePacks: [ServicePack] = [
        ServicePack(
            id: "instagram",
            name: "Instagram / Meta",
            subtitle: "instagram.com, cdninstagram.com, fbcdn.net",
            domains: ["instagram.com", "cdninstagram.com", "fbcdn.net"]
        ),
        ServicePack(
            id: "soundcloud",
            name: "SoundCloud",
            subtitle: "soundcloud.com, sndcdn.com",
            domains: ["soundcloud.com", "sndcdn.com"]
        ),
        ServicePack(
            id: "twitch",
            name: "Twitch",
            subtitle: "twitch.tv, ttvnw.net",
            domains: ["twitch.tv", "ttvnw.net"]
        ),
        ServicePack(
            id: "reddit",
            name: "Reddit",
            subtitle: "reddit.com, redd.it, redditstatic.com, redditmedia.com",
            domains: ["reddit.com", "redd.it", "redditstatic.com", "redditmedia.com"]
        ),
    ]

    var enabledServicePackIDs: Set<String> = Set(
        UserDefaults.standard.stringArray(forKey: "AdaptiveDPI.enabledServicePacks") ?? ["instagram", "soundcloud"]
    )

    static let builtInMonitoredServices: [CustomServiceItem] = [
        CustomServiceItem(name: "Discord", host: "discord.com", isBuiltIn: true),
        CustomServiceItem(name: "YouTube", host: "www.youtube.com", isBuiltIn: true),
        CustomServiceItem(name: "X (Twitter)", host: "x.com", isBuiltIn: true),
        CustomServiceItem(name: "Roblox", host: "www.roblox.com", isBuiltIn: true),
        CustomServiceItem(name: "GitHub", host: "github.com", isBuiltIn: true),
    ]
    var monitoredServices: [CustomServiceItem] = AppViewModel.builtInMonitoredServices
    var serviceProbeStates: [String: ServiceProbeStatus] = [:]
    var isCheckingServices: Bool = false
    var newServiceInput: String = ""
    var newServiceError: String? = nil
    var doctorChecks: [DoctorCheck] = []
    var logs: [RedactedLogEntry] = []

    var hostQuery: String = "github.com"
    var hostDiagnosisResult: String = ""
    var exclusionDraft: String = ""
    var userExclusions: [String] = []
    var statusBannerError: String?

    var showCalibrationSheet = false
    var calibrationStatus: String = "Не запускалась"
    var isCalibrating = false

    var systemPACEnabled: Bool = false
    var systemPACNote: String = ""
    var systemProxyConflict: Bool = false
    var hasStaleSystemPACRollback: Bool = false

    var launchAtLoginEnabled: Bool = false
    var launchAtLoginRequiresApproval: Bool = false
    var launchAtLoginStatusNote: String = ""

    private var policy: AdaptivePolicyHandle?
    private var proxyServer: LocalProxyServer?
    private var pacServer: PACServer?
    private let networkMonitor = NetworkMonitor()
    private let calibrationRunner = CalibrationRunner()
    private let exclusionBox = ExclusionSnapshotBox()
    @ObservationIgnored private let systemPACManager = SystemPACManager()
    @ObservationIgnored private let tier1Launcher = Tier1Launcher()
    @ObservationIgnored private var willTerminateObserver: NSObjectProtocol?
    @ObservationIgnored nonisolated(unsafe) private var wakeObserver: NSObjectProtocol?
    @ObservationIgnored nonisolated(unsafe) private var didBecomeActiveObserver: NSObjectProtocol?
    @ObservationIgnored private var lastSystemProxyCheckAt: Date = .distantPast
    @ObservationIgnored private var pendingRefreshTask: Task<Void, Never>?
    private var baseRulesTOML: String = "version = 1\n"

    var isProxyRunning: Bool {
        if case .listening = proxyState { return true }
        return false
    }

    var effectivePACProxyPort: UInt16 {
        if useTier1InPAC && tier1ProxyActive {
            return tier1Port
        }
        return UInt16(proxyPortText) ?? 10808
    }

    var tier1BinaryPath: String {
        let fm = FileManager.default
        let candidates: [String?] = [
            Bundle.main.bundleURL
                .appendingPathComponent("Contents/MacOS/adpi-macos-packet")
                .path,
            Bundle.main.executableURL?
                .deletingLastPathComponent()
                .appendingPathComponent("adpi-macos-packet")
                .path,
            URL(fileURLWithPath: fm.currentDirectoryPath)
                .appendingPathComponent("target/mac-packet-offline/aarch64-apple-darwin/release/adpi-macos-packet")
                .path,
        ]
        for case let path? in candidates where fm.isExecutableFile(atPath: path) {
            return path
        }
        return "adpi-macos-packet"
    }

    var tier1StartCommand: String {
        "sudo \"\(tier1BinaryPath)\" --proxy-fake \(tier1Port) --strategy adaptive"
    }

    var generation: UInt64 {
        metrics?.generation ?? 0
    }

    init() {
        bootstrap()
    }

    private var customServicesFileURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        return appSupport
            .appendingPathComponent("AdaptiveDPI", isDirectory: true)
            .appendingPathComponent("custom-services.json")
    }

    private func loadCustomServices() {
        var combined = Self.builtInMonitoredServices
        if let data = try? Data(contentsOf: customServicesFileURL),
           let decoded = try? JSONDecoder().decode([CustomServiceItem].self, from: data) {
            let builtInHosts = Set(combined.map { $0.host.lowercased() })
            var seen = builtInHosts
            for item in decoded where !item.isBuiltIn {
                let lower = item.host.lowercased()
                guard !lower.isEmpty, !seen.contains(lower) else { continue }
                seen.insert(lower)
                combined.append(CustomServiceItem(name: item.name, host: lower, isBuiltIn: false))
            }
        }
        monitoredServices = combined
    }

    private func saveCustomServices() {
        let customOnly = monitoredServices.filter { !$0.isBuiltIn }
        let url = customServicesFileURL
        do {
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(),
                withIntermediateDirectories: true
            )
            let data = try JSONEncoder().encode(customOnly)
            try data.write(to: url, options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            appendLog(category: "services", message: "Failed to persist custom services list")
        }
    }

    var extraBypassDomains: [String] {
        var seen = Set<String>()
        var result: [String] = []
        let candidates = monitoredServices.filter { !$0.isBuiltIn }.map(\.host)
            + Self.builtInServicePacks
                .filter { enabledServicePackIDs.contains($0.id) }
                .flatMap(\.domains)
        for raw in candidates {
            let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !lower.isEmpty, seen.insert(lower).inserted else { continue }
            result.append(lower)
        }
        return result
    }

    func toggleServicePack(_ id: String, enabled: Bool) {
        if enabled {
            enabledServicePackIDs.insert(id)
        } else {
            enabledServicePackIDs.remove(id)
        }
        UserDefaults.standard.set(Array(enabledServicePackIDs).sorted(), forKey: "AdaptiveDPI.enabledServicePacks")
        rebuildPolicyRulesWithCustomServices()
        refreshPACScriptIfRunning()
    }

    private func effectiveRulesTOML() -> String {
        let domains = extraBypassDomains
        guard !domains.isEmpty else { return baseRulesTOML }
        var extra: [String] = []
        for host in domains {
            let escaped = tomlEscape(host)
            extra.append("""
            [[rules]]
            pattern = "\(escaped)"
            action = "allow"
            strategy_candidates = ["tls_fake_sni", "tls_multidisorder"]

            [[rules]]
            pattern = "*.\(escaped)"
            action = "allow"
            strategy_candidates = ["tls_fake_sni", "tls_multidisorder"]
            """)
        }
        return baseRulesTOML + "\n" + extra.joined(separator: "\n\n") + "\n"
    }

    private func rebuildPolicyRulesWithCustomServices() {
        let rulesTOML = effectiveRulesTOML()
        let userTOML = userExclusions.isEmpty ? nil : exportUserConfigTOML()
        do {
            try policy?.reload(base: rulesTOML, user: userTOML)
            refreshPACScriptIfRunning()
        } catch {
            appendLog(category: "services", message: "Failed to reload policy with custom services")
        }
    }

    func addCustomService() {
        newServiceError = nil
        guard let host = ServiceProbe.normalizeHost(from: newServiceInput), !host.isEmpty else {
            newServiceError = "Введите корректный домен или ссылку"
            return
        }
        let lower = host.lowercased()
        guard !monitoredServices.contains(where: { $0.host.lowercased() == lower }) else {
            newServiceError = "Этот сайт уже есть в списке"
            return
        }
        monitoredServices.append(CustomServiceItem(name: lower, host: lower, isBuiltIn: false))
        saveCustomServices()
        newServiceInput = ""
        newServiceError = nil
        rebuildPolicyRulesWithCustomServices()
        appendLog(category: "services", message: "Custom service added")

        let proxyPort = activeProbeProxyPort()
        let tier1Active = tier1ProxyActive
        Task { [weak self] in
            let result = await ServiceProbe.probeHTTPS(host: lower, proxyPort: proxyPort, timeoutSeconds: 4.0)
            await MainActor.run { [weak self] in
                guard let self else { return }
                if result.ok {
                    self.serviceProbeStates[lower] = proxyPort != nil
                        ? .workingViaAdaptive(ms: Int(result.elapsedMS))
                        : .workingDirect(ms: Int(result.elapsedMS))
                } else {
                    self.serviceProbeStates[lower] = .needsTier1OrVPN(
                        detail: tier1Active ? "Нужен Clash Verge / VPN" : "Включите Усиленный обход или VPN"
                    )
                }
            }
        }
    }

    func removeCustomService(host: String) {
        let lower = host.lowercased()
        let beforeCount = monitoredServices.count
        monitoredServices.removeAll { !$0.isBuiltIn && $0.host.lowercased() == lower }
        guard monitoredServices.count != beforeCount else { return }
        saveCustomServices()
        serviceProbeStates.removeValue(forKey: host)
        serviceProbeStates.removeValue(forKey: lower)
        rebuildPolicyRulesWithCustomServices()
        appendLog(category: "services", message: "Custom service removed")
    }

    private func activeProbeProxyPort() -> UInt16? {
        if tier1ProxyActive {
            return tier1Port
        }
        if isProxyRunning {
            return UInt16(proxyPortText) ?? 10808
        }
        return nil
    }

    func checkAllServices() {
        guard !isCheckingServices else { return }
        isCheckingServices = true
        let items = monitoredServices
        let proxyPort = activeProbeProxyPort()
        let tier1Active = tier1ProxyActive
        Task { [weak self] in
            let results = await withTaskGroup(of: (String, ServiceProbeStatus).self) { group in
                for item in items {
                    let host = item.host
                    group.addTask {
                        let res = await ServiceProbe.probeHTTPS(host: host, proxyPort: proxyPort, timeoutSeconds: 4.0)
                        let status: ServiceProbeStatus
                        if res.ok {
                            status = proxyPort != nil
                                ? .workingViaAdaptive(ms: Int(res.elapsedMS))
                                : .workingDirect(ms: Int(res.elapsedMS))
                        } else {
                            status = .needsTier1OrVPN(
                                detail: tier1Active ? "Нужен Clash Verge / VPN" : "Включите Усиленный обход или VPN"
                            )
                        }
                        return (host, status)
                    }
                }
                var collected: [(String, ServiceProbeStatus)] = []
                for await pair in group {
                    collected.append(pair)
                }
                return collected
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                for (host, status) in results {
                    self.serviceProbeStates[host] = status
                }
                self.isCheckingServices = false
            }
        }
    }

    private func bootstrap() {
        // Load domains.toml in priority order: bundle -> Application Support -> cwd -> empty fallback.
        let candidates: [(URL?, String)] = [
            (Bundle.main.url(forResource: "domains", withExtension: "toml"), "bundle:domains.toml"),
            (
                FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
                    .appendingPathComponent("AdaptiveDPI/domains.toml"),
                "user:domains.toml"
            ),
            (
                URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                    .appendingPathComponent("config/domains.toml"),
                "cwd:domains.toml"
            ),
        ]
        var loaded = false
        for (url, source) in candidates {
            guard let url, let text = try? String(contentsOf: url, encoding: .utf8), !text.isEmpty else {
                continue
            }
            baseRulesTOML = text
            loadedRulesSource = source
            loaded = true
            break
        }
        if !loaded {
            baseRulesTOML = "version = 1\n"
            loadedRulesSource = "empty"
        }
        loadCustomServices()
        do {
            let store = try AdaptivePolicyHandle()
            try store.reload(base: effectiveRulesTOML())
            policy = store
            capabilities = RustPolicy.capabilities(mode: .localConnectProxy)
            appendLog(category: "init", message: "Rust policy engine initialized (generation 1, \(loadedRulesSource))")
        } catch {
            baseRulesTOML = "version = 1\n"
            loadedRulesSource = "empty"
            statusBannerError = "Не удалось инициализировать Rust policy engine"
            appendLog(category: "error", message: "Rust policy engine init failed")
        }
        rebuildPolicyRulesWithCustomServices()
        networkMonitor.start { [weak self] snapshot in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.pathSnapshot = snapshot
                self.appendLog(category: "path", message: "Network path updated: \(snapshot.interfaceKind)")
                self.refresh()
            }
        }
        if systemPACManager.hasPendingRollback() {
            hasStaleSystemPACRollback = true
            systemPACNote = "Обнаружен незавершённый откат системного PAC"
        }
        willTerminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                if self.tier1Launcher.hasManagedPID() {
                    self.tier1Launcher.stop()
                }
                if self.systemPACEnabled {
                    try? self.systemPACManager.restoreSystemPAC()
                }
            }
        }
        refreshLaunchAtLoginStatus()
        didBecomeActiveObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.verifySystemProxyStatus(force: true)
            }
        }
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let port = self.tier1Port
                let active = await Self.probeTier1LoopbackAsync(port: port)
                self.tier1ProxyActive = active
                self.syncTier1Forwarding()
                if self.useTier1InPAC {
                    self.refreshPACScriptIfRunning()
                }
                self.verifySystemProxyStatus(force: true)
                self.appendLog(category: "power", message: "System woke from sleep; Tier 1 active: \(active)")
                self.scheduleRefresh()
            }
        }
        hostsPinActive = Tier1Launcher.hasAdaptiveDPIHostsPin()
        refresh()
        probeTier1Loopback()
    }

    deinit {
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
        }
        if let didBecomeActiveObserver {
            NotificationCenter.default.removeObserver(didBecomeActiveObserver)
        }
    }

    func refreshLaunchAtLoginStatus() {
        switch SMAppService.mainApp.status {
        case .enabled:
            launchAtLoginEnabled = true
            launchAtLoginRequiresApproval = false
            launchAtLoginStatusNote = ""
        case .requiresApproval:
            launchAtLoginEnabled = true
            launchAtLoginRequiresApproval = true
            launchAtLoginStatusNote = "Требуется подтверждение в Настройках → Объекты входа"
        case .notRegistered, .notFound:
            launchAtLoginEnabled = false
            launchAtLoginRequiresApproval = false
            launchAtLoginStatusNote = ""
        @unknown default:
            launchAtLoginEnabled = false
            launchAtLoginRequiresApproval = false
            launchAtLoginStatusNote = ""
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        var failureNote: String?
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            if enabled {
                failureNote = "Не удалось включить автозапуск: требуется /Applications/AdaptiveDPI.app"
            } else {
                failureNote = "Не удалось отключить автозапуск: \(error.localizedDescription)"
            }
            appendLog(category: "login", message: "SMAppService \(enabled ? "register" : "unregister") failed")
        }
        refreshLaunchAtLoginStatus()
        if let failureNote {
            launchAtLoginStatusNote = failureNote
        }
    }

    func openLoginItemsSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    private func scheduleRefresh() {
        pendingRefreshTask?.cancel()
        pendingRefreshTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 200_000_000)
            guard !Task.isCancelled, let self else { return }
            self.refresh()
        }
    }

    func openNetworkProxySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    func refresh() {
        hostsPinActive = Tier1Launcher.hasAdaptiveDPIHostsPin()
        metrics = policy?.metricsSnapshot()
        services = DiagnosticsService.defaultServices { [weak self] host in
            (try? self?.policy?.reason(host)) ?? .invalid
        }
        var checks = DiagnosticsService.runDoctor(
            extensionState: extensionLifecycle.state,
            proxyState: proxyState,
            pathSnapshot: pathSnapshot,
            activeGeneration: generation
        )
        checks.append(
            DoctorCheck(
                id: "tier1-proxy",
                title: "Уровень 1 (Fake-TLS, opt-in sudo)",
                status: tier1ProxyActive ? "PASS" : "INFO",
                detail: tier1ProxyActive
                    ? "127.0.0.1:\(tier1Port) активен (PAC: \(useTier1InPAC ? "направлен на Уровень 1" : "направлен на Уровень 0"))"
                    : "Остановлен (opt-in: sudo --proxy-fake \(tier1Port))"
            )
        )
        doctorChecks = checks
        verifySystemProxyStatus(force: false)
    }

    func verifySystemProxyStatus(force: Bool = false) {
        guard operationMode == .standalone && isProxyRunning else { return }
        if !force && Date().timeIntervalSince(lastSystemProxyCheckAt) < 3.0 { return }
        lastSystemProxyCheckAt = Date()

        let manager = systemPACManager
        let port = UInt16(proxyPortText) ?? 10808
        Task.detached(priority: .utility) { [weak self] in
            let status = manager.inspectSystemHTTPProxyStatus(ownPort: port)
            await MainActor.run { [weak self] in
                guard let self, self.operationMode == .standalone && self.isProxyRunning else { return }
                switch status {
                case .activeOnOwnProxy(let service):
                    self.systemPACEnabled = true
                    self.systemProxyConflict = false
                    self.systemPACNote = "Системный прокси включён на «\(service)» (выключится при остановке)"
                case .hijackedByForeignProxy(_, let endpoint):
                    self.systemPACEnabled = false
                    self.systemProxyConflict = true
                    self.systemPACNote = "Системный прокси перехвачен (\(endpoint)) — нажмите «Заменить прокси» или выберите «С Clash Verge»"
                case .disabled(let service):
                    self.systemPACEnabled = false
                    self.systemProxyConflict = true
                    self.systemPACNote = "Системный прокси отключён на «\(service)» — нажмите «Заменить прокси на AdaptiveDPI»"
                case .unavailable:
                    break
                }
            }
        }
    }

    func refreshDoctor() {
        refresh()
        probeTier1Loopback()
    }

    var clashVergeSnippet: String {
        let tier0Port = UInt16(proxyPortText) ?? 10808
        return ClashConfigPatcher.snippet(
            tier1Port: tier1Port,
            tier0Port: tier0Port,
            extraDomains: extraBypassDomains
        )
    }

    func copyTier1Command() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(tier1StartCommand, forType: .string)
        appendLog(category: "tier1", message: "Copied Tier 1 opt-in start command")
    }

    func copyClashVergeSnippet() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(clashVergeSnippet, forType: .string)
        tier1ProbeNote = "Сниппет для Clash Verge скопирован"
        appendLog(category: "tier1", message: "Copied Clash Verge YAML snippet")
    }

    func setUseTier1InPAC(_ enabled: Bool) {
        useTier1InPAC = enabled
        refreshPACScriptIfRunning()
        appendLog(category: "tier1", message: "PAC routing preference set to \(enabled ? "tier1" : "tier0") (effective port \(effectivePACProxyPort))")
        refresh()
    }

    func setOperationMode(_ mode: OperationMode) {
        operationMode = mode
        switch mode {
        case .standalone:
            if isProxyRunning {
                setSystemPACEnabled(true)
            }
        case .clashVerge:
            if systemPACEnabled {
                setSystemPACEnabled(false)
            }
        }
        appendLog(category: "mode", message: "Operation mode set to \(mode == .standalone ? "standalone" : "clash_verge")")
        refresh()
    }

    func patchClashConfigFromPanel() {
        clashPatchStatus = ""
        clashPatchError = nil

        let openPanel = NSOpenPanel()
        openPanel.title = "Выберите конфиг Clash Verge (.yaml)"
        openPanel.canChooseFiles = true
        openPanel.canChooseDirectories = false
        openPanel.allowsMultipleSelection = false
        let yamlTypes = ["yaml", "yml"].compactMap { UTType(filenameExtension: $0) }
        if !yamlTypes.isEmpty {
            openPanel.allowedContentTypes = yamlTypes
        }

        guard openPanel.runModal() == .OK, let inputURL = openPanel.url else {
            return
        }

        do {
            let attributes = try FileManager.default.attributesOfItem(atPath: inputURL.path)
            if let fileSize = attributes[.size] as? Int, fileSize > ClashConfigPatcher.maxInputBytes {
                clashPatchError = "Файл слишком большой (максимум \(ClashConfigPatcher.maxInputBytes / 1024) КиБ)"
                appendLog(category: "clash", message: "Clash config patch rejected: input exceeds size limit")
                return
            }

            let data = try Data(contentsOf: inputURL)
            guard data.count <= ClashConfigPatcher.maxInputBytes else {
                clashPatchError = "Файл слишком большой (максимум \(ClashConfigPatcher.maxInputBytes / 1024) КиБ)"
                appendLog(category: "clash", message: "Clash config patch rejected: data exceeds size limit")
                return
            }
            guard let raw = String(data: data, encoding: .utf8) else {
                clashPatchError = "Не удалось прочитать файл как UTF-8"
                appendLog(category: "clash", message: "Clash config patch rejected: invalid UTF-8")
                return
            }

            let tier0Port = UInt16(proxyPortText) ?? 10808
            let result = try ClashConfigPatcher.patch(
                raw,
                tier1Port: tier1Port,
                tier0Port: tier0Port,
                extraDomains: extraBypassDomains
            )

            let savePanel = NSSavePanel()
            savePanel.title = "Сохранить настроенный конфиг Clash Verge"
            savePanel.nameFieldStringValue = "ClashVerge-AdaptiveDPI.yaml"
            if !yamlTypes.isEmpty {
                savePanel.allowedContentTypes = yamlTypes
            }

            guard savePanel.runModal() == .OK, let outputURL = savePanel.url else {
                return
            }

            guard let outputData = result.patchedYAML.data(using: .utf8) else {
                clashPatchError = "Не удалось закодировать результат в UTF-8"
                appendLog(category: "clash", message: "Clash config patch failed: UTF-8 encoding error")
                return
            }

            try outputData.write(to: outputURL, options: .atomic)

            if result.alreadyPatched {
                clashPatchStatus = "Конфиг уже настроен для AdaptiveDPI"
                appendLog(category: "clash", message: "Clash config already patched")
            } else {
                clashPatchStatus = "Готово: добавлено прокси \(result.addedProxies), обновлено правил \(result.updatedRules), fallback → \(result.fallbackGroup)"
                appendLog(category: "clash", message: "Clash config patched (addedProxies=\(result.addedProxies), updatedRules=\(result.updatedRules))")
            }
        } catch {
            clashPatchError = error.localizedDescription
            appendLog(category: "clash", message: "Clash config patch failed")
        }
    }

    func setAutoStartTier1WithProxy(_ enabled: Bool) {
        autoStartTier1WithProxy = enabled
        UserDefaults.standard.set(enabled, forKey: "AdaptiveDPI.autoStartTier1WithProxy")
    }

    func setTier1Toggle(_ enabled: Bool) {
        setAutoStartTier1WithProxy(enabled)
        if enabled {
            if (isProxyRunning || proxyServer != nil) && !tier1ProxyActive && !isStartingTier1 {
                startTier1OneClick()
            }
        } else if tier1ProxyActive {
            stopTier1OneClick()
        }
    }

    func cleanHostsPin() {
        guard !isCleaningHostsPin else { return }
        isCleaningHostsPin = true
        hostsPinStatusNote = ""
        let launcher = tier1Launcher
        let binary = tier1BinaryPath
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try launcher.cleanHosts(binaryPath: binary)
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.isCleaningHostsPin = false
                    self.hostsPinActive = Tier1Launcher.hasAdaptiveDPIHostsPin()
                    self.hostsPinStatusNote = "Блок AdaptiveDPI удалён из /etc/hosts"
                    self.appendLog(category: "hosts", message: "Removed AdaptiveDPI dns_pin block from /etc/hosts")
                }
            } catch {
                let message = error.localizedDescription
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.isCleaningHostsPin = false
                    self.hostsPinActive = Tier1Launcher.hasAdaptiveDPIHostsPin()
                    self.hostsPinStatusNote = message
                    self.appendLog(category: "error", message: "Failed to clean /etc/hosts: \(message)")
                }
            }
        }
    }

    func startTier1OneClick() {
        guard !isStartingTier1 else { return }
        isStartingTier1 = true
        tier1ProbeNote = "Запрос прав для запуска Уровня 1..."
        let launcher = tier1Launcher
        let binaryPath = tier1BinaryPath
        let port = tier1Port
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try launcher.start(binaryPath: binaryPath, port: port)
                let active = await Self.probeTier1LoopbackAsync(port: port)
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.isStartingTier1 = false
                    self.tier1ProxyActive = active
                    self.syncTier1Forwarding()
                    self.useTier1InPAC = true
                    self.refreshPACScriptIfRunning()
                    if active {
                        self.tier1ProbeNote = "Уровень 1 запущен на 127.0.0.1:\(port) — PAC переключён"
                        self.appendLog(category: "tier1", message: "Tier 1 started via 1-click launcher on :\(port)")
                    } else {
                        self.tier1ProbeNote = "Уровень 1 запущен, но порт \(port) пока не отвечает"
                        self.appendLog(category: "tier1", message: "Tier 1 launcher returned 0 but port :\(port) did not answer")
                    }
                    self.refresh()
                }
            } catch {
                let message = error.localizedDescription
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    self.isStartingTier1 = false
                    self.tier1ProbeNote = message
                    self.appendLog(category: "tier1", message: "Tier 1 1-click launch failed or cancelled")
                    self.refresh()
                }
            }
        }
    }

    func stopTier1OneClick() {
        let launcher = tier1Launcher
        Task.detached(priority: .userInitiated) { [weak self] in
            launcher.stop()
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.appendLog(category: "tier1", message: "Tier 1 stopped via 1-click launcher")
                self.tier1ProxyActive = false
                self.syncTier1Forwarding()
                self.probeTier1Loopback()
            }
        }
    }

    private nonisolated static func probeTier1LoopbackAsync(port: UInt16) async -> Bool {
        for _ in 0..<8 {
            if Self.probeLoopbackTCP(port: port, timeoutMS: 150) {
                return true
            }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
        return false
    }

    func probeTier1Loopback() {
        let port = tier1Port
        Task.detached(priority: .utility) { [weak self] in
            let active = Self.probeLoopbackTCP(port: port, timeoutMS: 150)
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.tier1ProxyActive = active
                self.syncTier1Forwarding()
                let formatter = DateFormatter()
                formatter.dateFormat = "HH:mm:ss"
                let ts = formatter.string(from: Date())
                if active {
                    self.tier1ProbeNote = "Проверено в \(ts) — порт \(port) активен"
                } else {
                    self.tier1ProbeNote = "Проверено в \(ts) — порт \(port) не отвечает (запустите команду в Терминале)"
                }
                self.refreshPACScriptIfRunning()
                self.refresh()
            }
        }
    }

    private nonisolated static func probeLoopbackTCP(port: UInt16, timeoutMS: Int32) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        guard flags >= 0, Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            return false
        }

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if connectResult == 0 {
            return true
        }
        guard errno == EINPROGRESS else {
            return false
        }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pollResult = Darwin.poll(&pfd, 1, timeoutMS)
        guard pollResult > 0 else {
            return false
        }

        var soError: Int32 = 0
        var soErrorLen = socklen_t(MemoryLayout<Int32>.size)
        let optResult = Darwin.getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen)
        return optResult == 0 && soError == 0
    }

    private func buildPACScript() -> String {
        RustPolicy.generatePAC(
            base: effectiveRulesTOML(),
            user: userExclusions.isEmpty ? nil : exportUserConfigTOML(),
            proxyPort: effectivePACProxyPort
        ) ?? "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n"
    }

    private func refreshPACScriptIfRunning() {
        pacServer?.updatePAC(buildPACScript())
    }

    private func syncTier1Forwarding() {
        proxyServer?.setTier1ForwardPort(tier1ProxyActive ? tier1Port : nil)
    }

    func toggleProxy() {
        if isProxyRunning || proxyState == .starting {
            stopProxy()
        } else {
            startProxy()
        }
        probeTier1Loopback()
    }

    func startProxy() {
        guard let port = UInt16(proxyPortText), port >= 1024 else {
            statusBannerError = "Порт должен быть в диапазоне 1024–65535"
            return
        }
        statusBannerError = nil
        let box = exclusionBox
        let portNum = port
        let policyHandle = policy
        let isAdaptive = adaptiveModeEnabled
        let fixedStrategy = selectedStrategy
        let server = LocalProxyServer(
            config: LocalProxyServer.Config(
                port: portNum,
                allowLoopbackTargetsForTests: false,
                strategy: isAdaptive ? .direct : fixedStrategy
            ),
            evaluatePolicy: { host in
                let excl = box.evaluate(host)
                if excl == .invalid || excl == .excluded {
                    return excl
                }
                if let policyHandle, let decision = try? policyHandle.evaluate(host) {
                    return decision.reason
                }
                return .direct
            },
            selectStrategy: { host in
                if isAdaptive, let policyHandle {
                    return policyHandle.selectStrategy(for: host)
                }
                return fixedStrategy
            },
            onBytes: { up, down in
                policyHandle?.recordBytes(upstream: up, downstream: down)
            },
            onOutcome: { [weak self] outcome in
                policyHandle?.recordOutcome(strategy: "direct", outcome: outcome)
                Task { @MainActor [weak self] in
                    self?.scheduleRefresh()
                }
            },
            onDomainOutcome: { [weak self] host, strategy, outcome in
                policyHandle?.recordDomainOutcome(host: host, strategy: strategy, outcome: outcome)
                Task { @MainActor [weak self] in
                    self?.scheduleRefresh()
                }
            },
            onStateChange: { [weak self] state in
                Task { @MainActor [weak self] in
                    self?.proxyState = state
                    self?.refresh()
                }
            }
        )
        do {
            try server.start()
            proxyServer = server
            syncTier1Forwarding()
            if autoStartTier1WithProxy && !tier1ProxyActive && !isStartingTier1 {
                startTier1OneClick()
            }
            if let pacPort = UInt16(pacPortText), pacPort >= 1024 {
                let pacScript = buildPACScript()
                let pac = PACServer(port: pacPort, initialPAC: pacScript) { [weak self] state in
                    Task { @MainActor [weak self] in
                        self?.pacState = state
                    }
                }
                try? pac.start()
                pacServer = pac
            }
            appendLog(category: "proxy", message: "Local opt-in proxy starting on 127.0.0.1:\(port) (\(isAdaptive ? "adaptive" : fixedStrategy.rawValue))")
            if operationMode == .standalone {
                setSystemPACEnabled(true)
            }
        } catch {
            proxyState = .failed(error.localizedDescription)
            statusBannerError = "Не удалось запустить локальный прокси"
            appendLog(category: "error", message: "Local opt-in proxy failed to start")
        }
        refresh()
    }

    func setSystemPACEnabled(_ enabled: Bool, overrideForeignProxy: Bool = false) {
        let manager = systemPACManager
        if enabled {
            guard isProxyRunning || proxyServer != nil else {
                systemPACEnabled = false
                systemProxyConflict = false
                systemPACNote = "Сначала запустите локальный прокси"
                return
            }
            let port = UInt16(proxyPortText) ?? 10808
            Task.detached(priority: .userInitiated) { [weak self] in
                do {
                    let service = try manager.enableSystemHTTPProxy(
                        port: port,
                        overrideForeignProxy: overrideForeignProxy
                    )
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        self.systemProxyConflict = false
                        self.systemPACEnabled = true
                        self.hasStaleSystemPACRollback = false
                        self.systemPACNote = "Системный прокси включён на «\(service)» (выключится при остановке)"
                        self.appendLog(category: "pac", message: "System HTTP proxy enabled")
                    }
                } catch let error as SystemPACError {
                    let isConflict: Bool
                    if case .conflictingProxyActive = error {
                        isConflict = true
                    } else {
                        isConflict = false
                    }
                    let message = error.localizedDescription
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        self.systemProxyConflict = isConflict
                        self.systemPACEnabled = false
                        self.systemPACNote = message
                        self.appendLog(category: "pac", message: "System HTTP proxy enable failed")
                    }
                } catch {
                    let message = error.localizedDescription
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        self.systemProxyConflict = false
                        self.systemPACEnabled = false
                        self.systemPACNote = message
                        self.appendLog(category: "pac", message: "System HTTP proxy enable failed")
                    }
                }
            }
        } else {
            systemProxyConflict = false
            Task.detached(priority: .userInitiated) { [weak self] in
                do {
                    try manager.restoreSystemPAC()
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        self.systemPACEnabled = false
                        self.systemProxyConflict = false
                        self.hasStaleSystemPACRollback = false
                        self.systemPACNote = "Системный PAC восстановлен"
                        self.appendLog(category: "pac", message: "System PAC restored")
                    }
                } catch {
                    let message = error.localizedDescription
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        self.systemPACNote = message
                        self.appendLog(category: "pac", message: "System PAC restore failed")
                    }
                }
            }
        }
    }

    func overrideForeignSystemProxy() {
        setSystemPACEnabled(true, overrideForeignProxy: true)
    }

    func restoreStaleSystemPAC() {
        setSystemPACEnabled(false)
    }

    func stopProxy() {
        if tier1Launcher.hasManagedPID() {
            tier1Launcher.stop()
            tier1ProxyActive = false
            appendLog(category: "tier1", message: "Tier 1 automatically stopped on proxy stop")
        }
        if systemPACEnabled {
            try? systemPACManager.restoreSystemPAC()
            systemPACEnabled = false
            hasStaleSystemPACRollback = false
            systemPACNote = "Системный PAC автоматически отключён"
            appendLog(category: "pac", message: "System PAC automatically restored on proxy stop")
        }
        proxyServer?.stop()
        proxyServer = nil
        pacServer?.stop()
        pacServer = nil
        proxyState = .stopped
        pacState = .stopped
        appendLog(category: "proxy", message: "Local opt-in proxy and PAC server stopped")
        refresh()
    }

    func diagnoseHost() {
        let trimmed = hostQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            hostDiagnosisResult = "Введите домен или IPv4"
            return
        }
        guard let decision = try? policy?.evaluate(trimmed) else {
            hostDiagnosisResult = "Ошибка оценки правила"
            return
        }
        switch decision.reason {
        case .unsupported:
            hostDiagnosisResult = "Идёт через обход AdaptiveDPI"
        case .excluded:
            hostDiagnosisResult = "Исключён — идёт напрямую"
        case .unmatched, .direct:
            hostDiagnosisResult = "Работает напрямую (обход не нужен)"
        case .invalid:
            hostDiagnosisResult = "Некорректный адрес"
        }
        // Do not log the hostname itself (redaction-safe local log).
        appendLog(category: "diagnose", message: "Policy checked (generation \(decision.generation))")
        refresh()
    }

    func addExclusion() {
        let trimmed = exclusionDraft.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty, !userExclusions.contains(trimmed) else { return }
        var next = userExclusions
        next.append(trimmed)
        applyUserExclusions(next)
        refreshPACScriptIfRunning()
    }

    func removeExclusion(_ entry: String) {
        let next = userExclusions.filter { $0 != entry }
        applyUserExclusions(next)
        refreshPACScriptIfRunning()
    }

    func exportUserConfigTOML() -> String {
        var lines = ["version = 1"]
        for item in userExclusions {
            lines.append("")
            lines.append("[[rules]]")
            lines.append("pattern = \"\(tomlEscape(item))\"")
            lines.append("action = \"exclude\"")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    func importConfigTOML(base: String?, user: String?) {
        let nextBase = base ?? baseRulesTOML
        do {
            try policy?.reload(base: nextBase, user: user)
            baseRulesTOML = nextBase
            let parsedExclusions = Self.extractExclusions(from: user)
            userExclusions = parsedExclusions
            exclusionBox.update(parsedExclusions)
            statusBannerError = nil
            appendLog(category: "config", message: "Configuration atomically reloaded")
            refreshPACScriptIfRunning()
        } catch {
            statusBannerError = "Импорт отклонён: невалидный TOML (прошлое поколение сохранено)"
            appendLog(category: "config", message: "Configuration reload rejected; previous generation kept")
        }
        refresh()
    }

    func runExplicitCalibration() {
        guard !isCalibrating else { return }
        isCalibrating = true
        showCalibrationSheet = false
        calibrationStatus = "Проверяем доступ к Discord..."
        var candidates: [String] = []
        if tier1ProxyActive {
            candidates.append("tier1_fake_tls")
        }
        if isProxyRunning {
            candidates.append("tier0_tls_split")
        }
        candidates.append("direct")
        let t1Port = tier1Port
        let t0Port = UInt16(proxyPortText) ?? 10808
        Task {
            do {
                let verdict = try await calibrationRunner.run(
                    userConfirmed: true,
                    candidates: candidates
                ) { strategy, isConfirm in
                    let port: UInt16?
                    switch strategy {
                    case "tier1_fake_tls":
                        port = t1Port
                    case "tier0_tls_split":
                        port = t0Port
                    default:
                        port = nil
                    }
                    let res = await ServiceProbe.probeHTTPS(
                        host: "discord.com",
                        proxyPort: port,
                        timeoutSeconds: 4.0
                    )
                    return CalibrationProbeResult(
                        strategyID: strategy,
                        bytesUsed: res.bytes,
                        elapsedMS: res.elapsedMS,
                        outcome: res.ok ? .success : .transportFailure,
                        isConfirmation: isConfirm
                    )
                }
                switch verdict {
                case .confirmed("tier1_fake_tls", _, _):
                    calibrationStatus = "Работает: Усиленный обход (\(t1Port)) подтверждён"
                case .confirmed("tier0_tls_split", _, _):
                    calibrationStatus = "Работает: базовый обход (\(t0Port)) подтверждён"
                case .confirmed("direct", _, _):
                    calibrationStatus = "Работает напрямую без обхода"
                case .confirmed(let id, _, _):
                    calibrationStatus = "Подтверждено: \(id)"
                case .rejected:
                    calibrationStatus = "Не удалось подтвердить обход — включите Усиленный обход или Clash Verge"
                }
                appendLog(category: "calibration", message: "Explicit calibration finished")
            } catch {
                calibrationStatus = "Ошибка калибровки"
                appendLog(category: "calibration", message: "Explicit calibration rejected")
            }
            isCalibrating = false
            refresh()
        }
    }

    private func tomlEscape(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
            .replacingOccurrences(of: "\r", with: "\\r")
    }

    private static func extractExclusions(from userTOML: String?) -> [String] {
        guard let userTOML else { return [] }
        var result: [String] = []
        var currentPattern: String?
        var isExclude = false
        func flush() {
            if isExclude, let p = currentPattern, !result.contains(p) {
                result.append(p)
            }
            currentPattern = nil
            isExclude = false
        }
        for rawLine in userTOML.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line == "[[rules]]" {
                flush()
            } else if line.hasPrefix("pattern"), let q1 = line.firstIndex(of: "\""), let q2 = line.lastIndex(of: "\""), q1 < q2 {
                currentPattern = String(line[line.index(after: q1)..<q2]).lowercased()
            } else if line.hasPrefix("action") && line.contains("\"exclude\"") {
                isExclude = true
            }
        }
        flush()
        return result
    }

    private func applyUserExclusions(_ next: [String]) {
        var lines = ["version = 1"]
        for item in next {
            lines.append("")
            lines.append("[[rules]]")
            lines.append("pattern = \"\(tomlEscape(item))\"")
            lines.append("action = \"exclude\"")
        }
        let userTOML = lines.joined(separator: "\n") + "\n"
        do {
            try policy?.reload(base: baseRulesTOML, user: userTOML)
            userExclusions = next
            exclusionBox.update(next)
            exclusionDraft = ""
            statusBannerError = nil
            appendLog(category: "rules", message: "User exclusions updated atomically (\(next.count) rules)")
        } catch {
            statusBannerError = "Неверный формат домена или CIDR — изменения отклонены"
            appendLog(category: "rules", message: "User exclusion rejected; rollback preserved")
        }
        refresh()
    }

    private func appendLog(category: String, message: String) {
        logs.insert(RedactedLogEntry(category: category, message: message), at: 0)
        if logs.count > 200 {
            logs.removeLast(logs.count - 200)
        }
    }
}
