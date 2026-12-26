import AdaptiveCore
import SwiftUI

struct CardSurface<Content: View>: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @ViewBuilder let content: Content

    var body: some View {
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(16)
            .background {
                if reduceTransparency {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(Color(nsColor: .controlBackgroundColor))
                } else {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .fill(.regularMaterial)
                }
            }
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
            )
    }
}

struct DashboardView: View {
    @Bindable var model: AppViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                // Primary status & big toggle
                CardSurface {
                    HStack(spacing: 20) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("AdaptiveDPI для macOS")
                                .font(.title2.weight(.semibold))
                            Text("Локальный обход блокировок на этом Mac без VPN и подмены сертификатов")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                            HStack(spacing: 8) {
                                statusBadge(
                                    label: model.isProxyRunning ? "Прокси активен" : "Прокси остановлен",
                                    color: model.isProxyRunning ? .green : .secondary
                                )
                                statusBadge(
                                    label: "NE Transparent Proxy: BLOCKED",
                                    color: .orange
                                )
                            }
                            .padding(.top, 4)
                        }
                        Spacer()
                        Button {
                            model.toggleProxy()
                        } label: {
                            Label(
                                model.isProxyRunning ? "Остановить" : "Включить",
                                systemImage: model.isProxyRunning ? "stop.circle.fill" : "play.circle.fill"
                            )
                            .font(.headline)
                            .frame(minWidth: 132)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .tint(model.isProxyRunning ? .red : .accentColor)
                        .accessibilityIdentifier("toggleProxyButton")
                        .accessibilityLabel(model.isProxyRunning ? "Остановить локальный прокси" : "Включить локальный прокси")
                        .accessibilityHint("Переключает только локальный opt-in прокси на 127.0.0.1 без изменения системных настроек сети")
                    }
                }

                // Unified operation mode & Tier 1 card
                CardSurface {
                    VStack(alignment: .leading, spacing: 14) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Режим работы")
                                .font(.headline)

                            Picker(
                                "Режим работы",
                                selection: Binding(
                                    get: { model.operationMode },
                                    set: { model.setOperationMode($0) }
                                )
                            ) {
                                ForEach(AppViewModel.OperationMode.allCases) { mode in
                                    Text(mode.rawValue).tag(mode)
                                }
                            }
                            .pickerStyle(.segmented)
                            .labelsHidden()
                            .frame(maxWidth: 360)
                            .accessibilityLabel("Режим работы")

                            Text(
                                model.operationMode == .standalone
                                    ? "Включает локальный системный прокси для Discord.app и браузеров (целевые сайты идут через обход, остальные — напрямую)"
                                    : "Системным прокси управляет Clash Verge — настройте свой .yaml во вкладке «Clash Verge»"
                            )
                            .font(.subheadline)
                            .foregroundStyle(.secondary)

                            if model.operationMode == .standalone {
                                if !model.systemPACNote.isEmpty {
                                    HStack(spacing: 8) {
                                        Label(
                                            model.systemPACNote,
                                            systemImage: model.systemPACEnabled
                                                ? "checkmark.circle.fill"
                                                : "exclamationmark.triangle.fill"
                                        )
                                        .font(.caption)
                                        .foregroundStyle(model.systemPACEnabled ? .green : .orange)
                                        Spacer()
                                        if model.hasStaleSystemPACRollback {
                                            Button("Восстановить сеть") {
                                                model.restoreStaleSystemPAC()
                                            }
                                            .controlSize(.small)
                                        }
                                        if !model.systemProxyConflict {
                                            Button("Настройки сети") {
                                                model.openNetworkProxySettings()
                                            }
                                            .controlSize(.small)
                                            .accessibilityLabel("Открыть системные настройки сети")
                                        }
                                    }
                                }
                                if model.systemProxyConflict {
                                    HStack(spacing: 8) {
                                        Button("Заменить прокси на AdaptiveDPI") {
                                            model.overrideForeignSystemProxy()
                                        }
                                        .buttonStyle(.borderedProminent)
                                        .controlSize(.regular)
                                        Button("Настройки сети") {
                                            model.openNetworkProxySettings()
                                        }
                                        .controlSize(.regular)
                                        .accessibilityLabel("Открыть системные настройки сети")
                                    }
                                    .padding(.top, 2)
                                }
                            }
                        }

                        Divider()

                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 8) {
                                    Text("Усиленный обход (Discord / X / Голос)")
                                        .font(.subheadline.weight(.semibold))
                                    statusBadge(
                                        label: model.tier1ProxyActive ? "Активен :\(model.tier1Port)" : "Выключен",
                                        color: model.tier1ProxyActive ? .green : .secondary
                                    )
                                }
                                Text("Fake-TLS + Discord Voice / Roblox UDP · при смене режима пароль не запрашивается")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Toggle(
                                "",
                                isOn: Binding(
                                    get: { model.autoStartTier1WithProxy },
                                    set: { model.setTier1Toggle($0) }
                                )
                            )
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .disabled(model.isStartingTier1)
                            .accessibilityLabel("Усиленный обход (Discord / X / Голос)")
                        }

                        Divider()

                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 12) {
                                Toggle(
                                    "Запускать при входе в систему",
                                    isOn: Binding(
                                        get: { model.launchAtLoginEnabled },
                                        set: { model.setLaunchAtLogin($0) }
                                    )
                                )
                                .accessibilityLabel("Запускать AdaptiveDPI при входе в систему")

                                Spacer()

                                if model.launchAtLoginRequiresApproval {
                                    Button("Объекты входа") {
                                        model.openLoginItemsSettings()
                                    }
                                    .controlSize(.small)
                                    .accessibilityLabel("Открыть настройки объектов входа")
                                }
                            }

                            if !model.launchAtLoginStatusNote.isEmpty {
                                Text(model.launchAtLoginStatusNote)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                // Honest backend separation grid
                LazyVGrid(columns: Array(repeating: GridItem(.flexible(minimum: 120), spacing: 12), count: 4), spacing: 12) {
                    metricCard(
                        title: "System Extension",
                        value: model.extensionLifecycle.state.isTransparentReady ? "Активно" : "BLOCKED",
                        subtitle: "Требуется Apple Developer Team"
                    )
                    metricCard(
                        title: "Поколение правил",
                        value: "#\(model.generation)",
                        subtitle: "Rust Core (C ABI v1)"
                    )
                    metricCard(
                        title: "Активные слоты",
                        value: "\(model.metrics?.slots.active ?? 0)",
                        subtitle: "Пик: \(model.metrics?.slots.peak ?? 0)"
                    )
                    metricCard(
                        title: "Передано (UP / DOWN)",
                        value: "\(model.metrics?.bytes.upstream ?? 0) / \(model.metrics?.bytes.downstream ?? 0) B",
                        subtitle: "Без содержимого трафика"
                    )
                }

                if let error = model.statusBannerError {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                }

                // Honest capabilities summary
                CardSurface {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Что обходит AdaptiveDPI")
                            .font(.headline)
                        Text("Работает без VPN: Discord (чат и голос), X, Roblox, YouTube, GitHub и ваши сайты из вкладки «Сервисы»")
                            .font(.subheadline)
                        Text("Когда нужен Clash Verge / VPN: сайты с блокировкой по региону (ChatGPT, Claude, Gemini) или жёсткие блокировки по IP")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding(20)
        }
    }

    private func statusBadge(label: String, color: Color) -> some View {
        Text(label)
            .font(.caption.weight(.medium))
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(color.opacity(0.16), in: Capsule())
            .foregroundStyle(color)
    }

    private func metricCard(title: String, value: String, subtitle: String) -> some View {
        CardSurface {
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.title3.weight(.semibold))
                    .monospacedDigit()
                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .accessibilityElement(children: .combine)
    }
}

struct ClashVergeView: View {
    @Bindable var model: AppViewModel
    @State private var showManualSetup = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                CardSurface {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Связка с Clash Verge")
                            .font(.title2.weight(.semibold))
                        Text("AdaptiveDPI берёт на себя Discord (включая голос), X, Roblox и GitHub. YouTube, AI и глубокие блокировки остаются на вашем VPN")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Автоматическая настройка конфига")
                            .font(.headline)

                        VStack(alignment: .leading, spacing: 6) {
                            Label("1. Нажмите кнопку ниже и выберите свой локальный файл .yaml из Clash Verge", systemImage: "1.circle.fill")
                                .font(.subheadline)
                            Label("2. Сохраните готовый файл ClashVerge-AdaptiveDPI.yaml в удобное место", systemImage: "2.circle.fill")
                                .font(.subheadline)
                            Label("3. Импортируйте его в Clash Verge и переключите режим в «Обзор» на «С Clash Verge»", systemImage: "3.circle.fill")
                                .font(.subheadline)
                        }
                        .foregroundStyle(.secondary)

                        Button {
                            model.patchClashConfigFromPanel()
                        } label: {
                            Label("Настроить мой конфиг (.yaml)...", systemImage: "doc.badge.gearshape")
                                .font(.headline)
                        }
                        .buttonStyle(.borderedProminent)
                        .padding(.top, 4)

                        if !model.clashPatchStatus.isEmpty {
                            Label(model.clashPatchStatus, systemImage: "checkmark.circle.fill")
                                .font(.subheadline)
                                .foregroundStyle(.green)
                        }

                        if let error = model.clashPatchError {
                            Label(error, systemImage: "exclamationmark.triangle.fill")
                                .font(.subheadline)
                                .foregroundStyle(.red)
                        }

                        Divider()

                        Label(
                            "Файл обрабатывается полностью локально на вашем Mac. Пароли, UUID и ключи серверов не изменяются и никуда не отправляются",
                            systemImage: "lock.shield"
                        )
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 0) {
                        Button {
                            withAnimation(.easeInOut(duration: 0.15)) {
                                showManualSetup.toggle()
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: showManualSetup ? "chevron.down" : "chevron.right")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .frame(width: 12)
                                Text("Дополнительно / ручная настройка")
                                    .font(.headline)
                                Spacer()
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        if showManualSetup {
                            VStack(alignment: .leading, spacing: 10) {
                                HStack(spacing: 10) {
                                    Button("Копировать сниппет Clash Verge") {
                                        model.copyClashVergeSnippet()
                                    }
                                    .accessibilityLabel("Копировать YAML-сниппет для Clash Verge")

                                    Button("Настройки сети") {
                                        model.openNetworkProxySettings()
                                    }
                                    .accessibilityLabel("Открыть системные настройки сети")
                                }

                                HStack(spacing: 8) {
                                    Text("Локальный PAC URL:")
                                        .font(.caption.weight(.medium))
                                        .foregroundStyle(.secondary)
                                    Text(model.pacURLString)
                                        .font(.caption.monospaced())
                                        .textSelection(.enabled)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            }
                            .padding(.top, 10)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(20)
        }
    }
}

struct ServicesView: View {
    @Bindable var model: AppViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    Text("Сервисы")
                        .font(.title2.weight(.semibold))
                    Spacer()
                    Button {
                        model.checkAllServices()
                    } label: {
                        HStack(spacing: 6) {
                            if model.isCheckingServices {
                                ProgressView()
                                    .controlSize(.small)
                            }
                            Text("Обновить")
                        }
                    }
                    .disabled(model.isCheckingServices)
                    .accessibilityLabel("Проверить доступность сервисов")
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            TextField("Например: rutracker.org или https://...", text: $model.newServiceInput)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit { model.addCustomService() }
                                .accessibilityLabel("Добавить свой сайт или ссылку")
                            Button("Добавить") {
                                model.addCustomService()
                            }
                            .buttonStyle(.borderedProminent)
                        }
                        if let error = model.newServiceError, !error.isEmpty {
                            Text(error)
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                    }
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Дополнительные сервисы (в 1 клик)")
                            .font(.headline)
                        Text("Включённые пакеты сразу добавляются в обход и в авто-патчер Clash Verge")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        ForEach(AppViewModel.builtInServicePacks) { pack in
                            HStack(alignment: .center, spacing: 12) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(pack.name)
                                        .font(.subheadline.weight(.medium))
                                    Text(pack.subtitle)
                                        .font(.caption2.monospaced())
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                Toggle(
                                    "",
                                    isOn: Binding(
                                        get: { model.enabledServicePackIDs.contains(pack.id) },
                                        set: { model.toggleServicePack(pack.id, enabled: $0) }
                                    )
                                )
                                .toggleStyle(.switch)
                                .labelsHidden()
                                .accessibilityLabel(pack.name)
                            }
                        }
                    }
                }

                LazyVGrid(columns: [GridItem(.adaptive(minimum: 260), spacing: 12)], spacing: 12) {
                    ForEach(model.monitoredServices) { item in
                        let status = model.serviceProbeStates[item.host]
                        let pill = statusPill(status: status, isChecking: model.isCheckingServices)
                        CardSurface {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack(spacing: 8) {
                                    Text(item.name)
                                        .font(.headline)
                                        .lineLimit(1)
                                    Spacer()
                                    Text(pill.label)
                                        .font(.caption.weight(.medium))
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 3)
                                        .background(pill.color.opacity(0.16), in: Capsule())
                                        .foregroundStyle(pill.color)
                                    if !item.isBuiltIn {
                                        Button(role: .destructive) {
                                            model.removeCustomService(host: item.host)
                                        } label: {
                                            Image(systemName: "trash")
                                                .font(.caption)
                                        }
                                        .buttonStyle(.borderless)
                                        .accessibilityLabel("Удалить \(item.host)")
                                    }
                                }
                                Text(item.host)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                Text(pill.hint)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            .padding(20)
        }
        .onAppear {
            if model.serviceProbeStates.isEmpty {
                model.checkAllServices()
            }
        }
    }

    private func statusPill(
        status: ServiceProbeStatus?,
        isChecking: Bool
    ) -> (label: String, color: Color, hint: String) {
        if let status {
            switch status {
            case .workingViaAdaptive(let ms):
                return ("Работает · \(ms) мс", .green, "Доступен через обход AdaptiveDPI")
            case .workingDirect(let ms):
                return ("Напрямую · \(ms) мс", .blue, "Доступен без обхода")
            case .needsTier1OrVPN(let detail):
                return ("Нужен обход / VPN", .orange, detail)
            case .checking:
                return ("Проверяется", .secondary, "Выполняется HTTPS-проверка")
            case .unchecked:
                return isChecking
                    ? ("Проверяется", .secondary, "Выполняется HTTPS-проверка")
                    : ("Не проверено", .secondary, "Нажмите «Обновить» для проверки")
            }
        }
        return isChecking
            ? ("Проверяется", .secondary, "Выполняется HTTPS-проверка")
            : ("Не проверено", .secondary, "Нажмите «Обновить» для проверки")
    }
}

struct DiagnosticsView: View {
    @Bindable var model: AppViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                CardSurface {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Read-only Doctor")
                                .font(.headline)
                            Spacer()
                            Button("Обновить") { model.refreshDoctor() }
                                .accessibilityLabel("Обновить диагностику")
                        }
                        ForEach(model.doctorChecks) { check in
                            HStack(alignment: .top) {
                                Text(check.status)
                                    .font(.caption.weight(.bold))
                                    .frame(width: 86, alignment: .leading)
                                    .foregroundStyle(statusColor(check.status))
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(check.title).font(.subheadline.weight(.medium))
                                    Text(check.detail).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                        }
                    }
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Проверка правила домена / IPv4")
                            .font(.headline)
                        HStack {
                            TextField("github.com", text: $model.hostQuery)
                                .textFieldStyle(.roundedBorder)
                                .accessibilityLabel("Домен или IPv4 для проверки")
                            Button("Проверить") { model.diagnoseHost() }
                        }
                        if !model.hostDiagnosisResult.isEmpty {
                            Text(model.hostDiagnosisResult)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Активная калибровка (только по команде)")
                            .font(.headline)
                        Text("Проверяет реальный доступ к Discord (до 3 проб по 4 с)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack {
                            Button("Запустить калибровку...") {
                                model.showCalibrationSheet = true
                            }
                            .disabled(model.isCalibrating)
                            Text(model.calibrationStatus)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .padding(20)
        }
        .confirmationDialog(
            "Запустить ограниченную калибровку?",
            isPresented: $model.showCalibrationSheet
        ) {
            Button("Подтвердить (3 пробы / 256 КиБ)") {
                model.runExplicitCalibration()
            }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Проверяет реальный доступ к Discord (до 3 проб по 4 с, не более 256 КиБ суммарно)")
        }
    }

    private func statusColor(_ status: String) -> Color {
        switch status {
        case "PASS": .green
        case "BLOCKED", "FAIL": .orange
        case "WARN": .yellow
        default: .secondary
        }
    }
}

struct RulesView: View {
    @Bindable var model: AppViewModel
    @State private var importTOML = ""
    @State private var exportedTOML = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                CardSurface {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Пользовательские исключения (always direct)")
                            .font(.headline)
                        HStack {
                            TextField("example.com или *.example.com", text: $model.exclusionDraft)
                                .textFieldStyle(.roundedBorder)
                                .accessibilityLabel("Добавить исключение")
                            Button("Добавить") { model.addExclusion() }
                        }
                        if model.userExclusions.isEmpty {
                            Text("Список исключений пуст")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach(model.userExclusions, id: \.self) { entry in
                                HStack {
                                    Text(entry).font(.body.monospaced())
                                    Spacer()
                                    Button("Удалить", role: .destructive) {
                                        model.removeExclusion(entry)
                                    }
                                    .buttonStyle(.borderless)
                                }
                            }
                        }
                    }
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Настройки локального прокси (Уровень 0, без root)")
                            .font(.headline)
                        Toggle("Автовыбор стратегий (AdaptiveDPI)", isOn: $model.adaptiveModeEnabled)
                            .accessibilityLabel("Автовыбор стратегий per-domain с пассивным failover")
                        HStack(spacing: 10) {
                            Text("Фиксированная стратегия (override):")
                            Picker("Фиксированная стратегия (override):", selection: $model.selectedStrategy) {
                                ForEach(MacFlowStrategy.allCases) { s in
                                    Text(s.displayName).tag(s)
                                }
                            }
                            .labelsHidden()
                            .pickerStyle(.menu)
                            .frame(maxWidth: 280)
                            .disabled(model.adaptiveModeEnabled)
                            Spacer()
                        }
                        HStack {
                            Text("Порт 127.0.0.1:")
                            TextField("10808", text: $model.proxyPortText)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 96)
                                .accessibilityLabel("Порт локального прокси")
                            Text("PAC-порт:")
                            TextField("10809", text: $model.pacPortText)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 96)
                                .accessibilityLabel("Порт PAC-сервера")
                        }
                        HStack {
                            Text("PAC URL: \(model.pacURLString)")
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                            Spacer()
                            Button("Копировать URL") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(model.pacURLString, forType: .string)
                            }
                        }
                        Text("Chrome/Brave/Edge: включите Secure DNS (DoH) и при необходимости отключите QUIC в chrome://flags/#enable-quic. Firefox: Use system proxy settings + network.http.http3.enable = false")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 8) {
                            Text("DNS-пин /etc/hosts (Roblox и YouTube)")
                                .font(.headline)
                            let badgeColor: Color = model.hostsPinActive ? .green : .secondary
                            Text(model.hostsPinActive ? "Активен в /etc/hosts" : "Не установлен")
                                .font(.caption.weight(.medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(badgeColor.opacity(0.16), in: Capsule())
                                .foregroundStyle(badgeColor)
                        }
                        Text("Уровень 1 добавляет обратимый блок # BEGIN AdaptiveDPI для tr.rbxcdn.com и yt3.ggpht.com")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        HStack(spacing: 10) {
                            Button("Очистить /etc/hosts") {
                                model.cleanHostsPin()
                            }
                            .disabled(!model.hostsPinActive || model.isCleaningHostsPin)
                            if !model.hostsPinStatusNote.isEmpty {
                                Text(model.hostsPinStatusNote)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Импорт / экспорт TOML (атомарный reload)")
                            .font(.headline)
                        TextEditor(text: $importTOML)
                            .font(.caption.monospaced())
                            .frame(minHeight: 80)
                            .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.primary.opacity(0.1)))
                        HStack {
                            Button("Применить TOML") {
                                model.importConfigTOML(base: importTOML, user: nil)
                            }
                            Button("Экспортировать исключения") {
                                exportedTOML = model.exportUserConfigTOML()
                            }
                        }
                        if !exportedTOML.isEmpty {
                            Text(exportedTOML)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                }
            }
            .padding(20)
        }
    }
}

struct LogsMetricsView: View {
    var model: AppViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let m = model.metrics {
                    CardSurface {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Структурированные метрики (generation #\(m.generation))")
                                .font(.headline)
                            Text("Решения: direct=\(m.decisions.direct), unmatched=\(m.decisions.unmatched), excluded=\(m.decisions.excluded), unsupported=\(m.decisions.unsupported), invalid=\(m.decisions.invalid)")
                                .font(.caption.monospaced())
                            Text("Исходы: ok=\(m.outcomes.success), svc_err=\(m.outcomes.service_failure), dns_err=\(m.outcomes.dns_failure), tcp_err=\(m.outcomes.transport_failure), cancel=\(m.outcomes.cancelled), path=\(m.outcomes.path_changed), indet=\(m.outcomes.indeterminate)")
                                .font(.caption.monospaced())
                            Text("Reload: committed=\(m.reloads.committed), rejected=\(m.reloads.rejected)")
                                .font(.caption.monospaced())
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                CardSurface {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Редактированный локальный журнал (без хостов и payload)")
                            .font(.headline)
                        ForEach(model.logs) { entry in
                            HStack(alignment: .top, spacing: 8) {
                                Text(entry.category.uppercased())
                                    .font(.caption2.weight(.bold))
                                    .frame(width: 78, alignment: .leading)
                                    .foregroundStyle(.secondary)
                                Text(entry.message)
                                    .font(.caption.monospaced())
                                Spacer()
                            }
                        }
                    }
                }
            }
            .padding(20)
        }
    }
}
