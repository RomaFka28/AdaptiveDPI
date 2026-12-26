import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    var onReopen: (() -> Void)?
    nonisolated(unsafe) private var windowCloseObserver: NSObjectProtocol?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        windowCloseObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { _ in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    let hasVisibleMainWindow = NSApp.windows.contains {
                        $0.isVisible && $0.canBecomeMain && $0.level == .normal
                    }
                    if !hasVisibleMainWindow {
                        NSApp.setActivationPolicy(.accessory)
                    }
                }
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            onReopen?()
        }
        return true
    }

    deinit {
        if let windowCloseObserver {
            NotificationCenter.default.removeObserver(windowCloseObserver)
        }
    }
}

@main
struct AdaptiveDPIApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @Environment(\.openWindow) private var openWindow
    @State private var model = AppViewModel()

    private var appVersionLabel: String {
        let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "dev"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0"
        return "v\(short) (\(build))"
    }

    var body: some Scene {
        Window("AdaptiveDPI", id: "main") {
            NavigationSplitView {
                List(AppViewModel.Tab.allCases, selection: $model.selectedTab) { tab in
                    Label(tab.rawValue, systemImage: tab.icon)
                        .tag(tab)
                }
                .safeAreaInset(edge: .bottom, alignment: .leading, spacing: 0) {
                    Text(appVersionLabel)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                }
                .navigationSplitViewColumnWidth(min: 190, ideal: 210)
            } detail: {
                switch model.selectedTab {
                case .dashboard:
                    DashboardView(model: model)
                case .clash:
                    ClashVergeView(model: model)
                case .services:
                    ServicesView(model: model)
                case .diagnostics:
                    DiagnosticsView(model: model)
                case .rules:
                    RulesView(model: model)
                case .logs:
                    LogsMetricsView(model: model)
                }
            }
            .frame(minWidth: 780, minHeight: 520)
            .onAppear {
                appDelegate.onReopen = {
                    openMainWindow()
                }
            }
        }

        MenuBarExtra(
            "AdaptiveDPI",
            systemImage: model.isProxyRunning ? "shield.fill" : "shield.slash"
        ) {
            Button("Открыть окно AdaptiveDPI") {
                openMainWindow()
            }
            Divider()
            Text(model.isProxyRunning ? "Локальный прокси: активен" : "Локальный прокси: остановлен")
            Text(
                model.tier1ProxyActive
                    ? "Уровень 1 (\(String(model.tier1Port))): активен"
                    : "Уровень 1 (\(String(model.tier1Port))): остановлен"
            )
            Divider()
            Button(model.operationMode == .standalone ? "✓ Режим: Самостоятельно" : "Режим: Самостоятельно") {
                model.setOperationMode(.standalone)
            }
            Button(model.operationMode == .clashVerge ? "✓ Режим: С Clash Verge" : "Режим: С Clash Verge") {
                model.setOperationMode(.clashVerge)
            }
            Divider()
            Button(model.isProxyRunning ? "Остановить прокси" : "Включить прокси") {
                model.toggleProxy()
            }
            Button(model.tier1ProxyActive ? "Остановить Уровень 1" : "Запустить Уровень 1") {
                if model.tier1ProxyActive {
                    model.stopTier1OneClick()
                } else {
                    model.startTier1OneClick()
                }
            }
            Divider()
            Button("Выйти") {
                model.stopProxy()
                NSApplication.shared.terminate(nil)
            }
        }
    }

    private func openMainWindow() {
        NSApp.setActivationPolicy(.regular)
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                for win in NSApp.windows where win.canBecomeMain {
                    win.makeKeyAndOrderFront(nil)
                }
            }
        }
    }
}
