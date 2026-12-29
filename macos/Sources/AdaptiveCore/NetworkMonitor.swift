import Foundation
import Network

/// Read-only snapshot of the current macOS network path.
/// Never alters system interfaces, DNS, or proxy settings.
public struct PathSnapshot: Sendable, Equatable {
    public let satisfied: Bool
    public let interfaceKind: String
    public let supportsIPv4: Bool
    public let supportsIPv6: Bool
    public let supportsDNS: Bool
    public let isExpensive: Bool
    public let isConstrained: Bool

    public init(
        satisfied: Bool,
        interfaceKind: String,
        supportsIPv4: Bool,
        supportsIPv6: Bool,
        supportsDNS: Bool,
        isExpensive: Bool = false,
        isConstrained: Bool = false
    ) {
        self.satisfied = satisfied
        self.interfaceKind = interfaceKind
        self.supportsIPv4 = supportsIPv4
        self.supportsIPv6 = supportsIPv6
        self.supportsDNS = supportsDNS
        self.isExpensive = isExpensive
        self.isConstrained = isConstrained
    }
}

/// Observes general network path transitions (`Wi-Fi`, `Ethernet`, `VPN/other`,
/// `unsatisfied`, IPv4/IPv6) using `NWPathMonitor`.
public final class NetworkMonitor: @unchecked Sendable {
    private let monitor: NWPathMonitor
    private let queue = DispatchQueue(label: "com.adaptivedpi.mac.path-monitor")
    private let lock = NSLock()
    private var latest: PathSnapshot?
    private var onChange: (@Sendable (PathSnapshot) -> Void)?

    public init(requiredInterfaceType: NWInterface.InterfaceType? = nil) {
        if let requiredInterfaceType {
            monitor = NWPathMonitor(requiredInterfaceType: requiredInterfaceType)
        } else {
            monitor = NWPathMonitor()
        }
    }

    public var currentSnapshot: PathSnapshot? {
        lock.lock()
        defer { lock.unlock() }
        return latest
    }

    public func start(onChange: @escaping @Sendable (PathSnapshot) -> Void) {
        lock.lock()
        self.onChange = onChange
        lock.unlock()

        monitor.pathUpdateHandler = { [weak self] path in
            let snapshot = PathSnapshot(
                satisfied: path.status == .satisfied,
                interfaceKind: Self.describeInterface(path),
                supportsIPv4: path.supportsIPv4,
                supportsIPv6: path.supportsIPv6,
                supportsDNS: path.supportsDNS,
                isExpensive: path.isExpensive,
                isConstrained: path.isConstrained
            )
            guard let self else { return }
            self.lock.lock()
            let previous = self.latest
            self.latest = snapshot
            let handler = self.onChange
            self.lock.unlock()
            if previous != snapshot {
                handler?(snapshot)
            }
        }
        monitor.start(queue: queue)
    }

    public func stop() {
        monitor.cancel()
        lock.lock()
        onChange = nil
        lock.unlock()
    }

    deinit {
        monitor.cancel()
    }

    private static func describeInterface(_ path: NWPath) -> String {
        guard path.status == .satisfied else { return "unsatisfied" }
        if path.usesInterfaceType(.wifi) { return "wifi" }
        if path.usesInterfaceType(.wiredEthernet) { return "ethernet" }
        if path.usesInterfaceType(.cellular) { return "cellular" }
        if path.usesInterfaceType(.loopback) { return "loopback" }
        if path.usesInterfaceType(.other) { return "other_or_vpn" }
        return "unknown"
    }
}
