import Darwin
import Foundation

public enum Tier1LauncherError: Error, LocalizedError, Sendable {
    case binaryNotFound
    case unsafeBinaryPath
    case launchCancelledOrFailed(String)

    public var errorDescription: String? {
        switch self {
        case .binaryNotFound:
            return "Исполняемый файл adpi-macos-packet не найден."
        case .unsafeBinaryPath:
            return "Небезопасный путь, порт или идентификатор пользователя для запуска Уровня 1."
        case .launchCancelledOrFailed(let detail):
            return detail.isEmpty
                ? "Запуск Уровня 1 отменён или завершился с ошибкой."
                : "Запуск Уровня 1 не выполнен: \(detail)"
        }
    }
}

public struct Tier1Launcher: Sendable {
    public let pidFileURL: URL

    public init(pidFileURL: URL = Tier1Launcher.defaultPIDFileURL()) {
        self.pidFileURL = pidFileURL
    }

    public static func defaultPIDFileURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("AdaptiveDPI", isDirectory: true)
            .appendingPathComponent("tier1.pid", isDirectory: false)
    }

    public static func isSafeExecutablePath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), (1...1024).contains(path.count) else {
            return false
        }
        if path.split(separator: "/").contains("..") {
            return false
        }
        let forbiddenCharacters: Set<Character> = [
            "\n", "\r", "'", "\"", "`", "$", ";", "&", "|", "<", ">", "\\"
        ]
        for char in path where forbiddenCharacters.contains(char) {
            return false
        }
        for scalar in path.unicodeScalars where CharacterSet.controlCharacters.contains(scalar) {
            return false
        }
        return true
    }

    public static func hasAdaptiveDPIHostsPin(hostsPath: String = "/etc/hosts") -> Bool {
        guard let content = try? String(contentsOfFile: hostsPath, encoding: .utf8) else {
            return false
        }
        return content.contains("# BEGIN AdaptiveDPI")
    }

    public static func buildCleanHostsShellCommand(binaryPath: String) throws -> String {
        guard isSafeExecutablePath(binaryPath) else {
            throw Tier1LauncherError.unsafeBinaryPath
        }
        return "'\(binaryPath)' --clean-hosts"
    }

    public func cleanHosts(binaryPath: String) throws {
        guard FileManager.default.isExecutableFile(atPath: binaryPath) else {
            throw Tier1LauncherError.binaryNotFound
        }
        let shellCommand = try Self.buildCleanHostsShellCommand(binaryPath: binaryPath)
        let script = Self.buildAppleScriptSource(shellCommand: shellCommand)

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]

        let stderrPipe = Pipe()
        process.standardOutput = Pipe()
        process.standardError = stderrPipe

        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            throw Tier1LauncherError.launchCancelledOrFailed(error.localizedDescription)
        }

        if process.terminationStatus != 0 {
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            let errText = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw Tier1LauncherError.launchCancelledOrFailed(errText)
        }
    }

    public static func buildAuthorizedShellCommand(
        binaryPath: String,
        port: UInt16,
        uid: UInt32,
        gid: UInt32,
        pidFilePath: String
    ) throws -> String {
        guard isSafeExecutablePath(binaryPath),
              isSafeExecutablePath(pidFilePath),
              port >= 1024,
              uid != 0,
              gid != 0
        else {
            throw Tier1LauncherError.unsafeBinaryPath
        }
        return "SUDO_UID=\(uid) SUDO_GID=\(gid) '\(binaryPath)' --proxy-fake \(port) --strategy adaptive >/dev/null 2>&1 & echo $! > '\(pidFilePath)'"
    }

    public static func buildAppleScriptSource(shellCommand: String) -> String {
        let escaped = shellCommand
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "do shell script \"\(escaped)\" with administrator privileges"
    }

    public func hasManagedPID() -> Bool {
        guard let pid = readManagedPID() else { return false }
        return Darwin.kill(pid, 0) == 0
    }

    public func start(binaryPath: String, port: UInt16 = 10810) throws {
        guard FileManager.default.isExecutableFile(atPath: binaryPath) else {
            throw Tier1LauncherError.binaryNotFound
        }
        let parentDir = pidFileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)

        let uid = getuid()
        let gid = getgid()
        let shellCommand = try Self.buildAuthorizedShellCommand(
            binaryPath: binaryPath,
            port: port,
            uid: uid,
            gid: gid,
            pidFilePath: pidFileURL.path
        )
        let script = Self.buildAppleScriptSource(shellCommand: shellCommand)

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]

        let stderrPipe = Pipe()
        process.standardOutput = Pipe()
        process.standardError = stderrPipe

        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            throw Tier1LauncherError.launchCancelledOrFailed(error.localizedDescription)
        }

        if process.terminationStatus != 0 {
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            let errText = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw Tier1LauncherError.launchCancelledOrFailed(errText)
        }
    }

    public func stop() {
        guard let pid = readManagedPID() else {
            try? FileManager.default.removeItem(at: pidFileURL)
            return
        }
        if Darwin.kill(pid, 0) != 0 {
            if errno == EPERM {
                return
            }
            try? FileManager.default.removeItem(at: pidFileURL)
            return
        }

        if Darwin.kill(pid, SIGTERM) == -1 {
            if errno == EPERM {
                return
            }
            try? FileManager.default.removeItem(at: pidFileURL)
            return
        }
        for _ in 0..<12 {
            usleep(25_000)
            if Darwin.kill(pid, 0) != 0 {
                if errno == EPERM {
                    return
                }
                try? FileManager.default.removeItem(at: pidFileURL)
                return
            }
        }
        if Darwin.kill(pid, SIGKILL) == -1 && errno == EPERM {
            return
        }
        try? FileManager.default.removeItem(at: pidFileURL)
    }

    private func readManagedPID() -> pid_t? {
        guard let raw = try? String(contentsOf: pidFileURL, encoding: .utf8) else {
            return nil
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let value = Int32(trimmed), value > 1 else {
            return nil
        }
        return pid_t(value)
    }
}
