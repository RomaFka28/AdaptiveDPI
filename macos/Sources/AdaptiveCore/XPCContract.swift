import Foundation

/// Versioned, bounded XPC message contract between the SwiftUI app and the
/// Network Extension provider.
///
/// Trust is anchored strictly to Apple code-signing identity (Team ID +
/// designated requirement), never to PID, executable path, or Mach name alone.
public enum XPCProtocol {
    public static let version: UInt32 = 1
    public static let maxMessageBytes: Int = 65_536
    public static let defaultTimeoutSeconds: TimeInterval = 3.0
}

public enum XPCCommand: String, Codable, Sendable {
    case status
    case metrics
    case reloadPolicy
    case capabilities
    case shutdown
}

public struct XPCRequest: Codable, Sendable, Equatable {
    public let protocolVersion: UInt32
    public let requestID: UUID
    public let command: XPCCommand
    public let payload: Data?

    public init(
        protocolVersion: UInt32 = XPCProtocol.version,
        requestID: UUID = UUID(),
        command: XPCCommand,
        payload: Data? = nil
    ) {
        self.protocolVersion = protocolVersion
        self.requestID = requestID
        self.command = command
        self.payload = payload
    }
}

public struct XPCResponse: Codable, Sendable, Equatable {
    public let protocolVersion: UInt32
    public let requestID: UUID
    public let ok: Bool
    public let errorCode: String?
    public let payload: Data?

    public init(
        protocolVersion: UInt32 = XPCProtocol.version,
        requestID: UUID,
        ok: Bool,
        errorCode: String? = nil,
        payload: Data? = nil
    ) {
        self.protocolVersion = protocolVersion
        self.requestID = requestID
        self.ok = ok
        self.errorCode = errorCode
        self.payload = payload
    }
}

public enum XPCError: Error, Equatable, Sendable {
    case messageTooLarge(Int)
    case unsupportedVersion(UInt32)
    case unauthorizedPeer(String)
    case malformedMessage
    case requestIDMismatch
    case timedOut
}

/// Verified signing identity of an IPC peer.
public struct PeerIdentity: Sendable, Equatable {
    public let teamID: String
    public let bundleID: String
    public let matchesDesignatedRequirement: Bool

    public init(teamID: String, bundleID: String, matchesDesignatedRequirement: Bool) {
        self.teamID = teamID
        self.bundleID = bundleID
        self.matchesDesignatedRequirement = matchesDesignatedRequirement
    }
}

/// Validates peer identity using Team ID and designated requirement.
/// Never trusts PID or binary path.
public struct PeerIdentityValidator: Sendable {
    public let expectedTeamID: String
    public let allowedBundleIDs: Set<String>

    public init(expectedTeamID: String, allowedBundleIDs: Set<String>) {
        self.expectedTeamID = expectedTeamID
        self.allowedBundleIDs = allowedBundleIDs
    }

    public func validate(_ peer: PeerIdentity) -> Result<Void, XPCError> {
        guard !expectedTeamID.isEmpty, peer.teamID == expectedTeamID else {
            return .failure(.unauthorizedPeer("team_id_mismatch"))
        }
        guard peer.matchesDesignatedRequirement else {
            return .failure(.unauthorizedPeer("designated_requirement_failed"))
        }
        guard allowedBundleIDs.contains(peer.bundleID) else {
            return .failure(.unauthorizedPeer("bundle_id_not_allowed"))
        }
        return .success(())
    }
}

/// Pure codec enforcing version and hard size bounds for IPC messages.
public enum XPCCodec {
    public static func encodeRequest(_ request: XPCRequest) throws -> Data {
        guard request.protocolVersion == XPCProtocol.version else {
            throw XPCError.unsupportedVersion(request.protocolVersion)
        }
        let data = try JSONEncoder().encode(request)
        guard data.count <= XPCProtocol.maxMessageBytes else {
            throw XPCError.messageTooLarge(data.count)
        }
        return data
    }

    public static func decodeRequest(_ data: Data) throws -> XPCRequest {
        guard data.count <= XPCProtocol.maxMessageBytes else {
            throw XPCError.messageTooLarge(data.count)
        }
        let decoded: XPCRequest
        do {
            decoded = try JSONDecoder().decode(XPCRequest.self, from: data)
        } catch {
            throw XPCError.malformedMessage
        }
        guard decoded.protocolVersion == XPCProtocol.version else {
            throw XPCError.unsupportedVersion(decoded.protocolVersion)
        }
        return decoded
    }

    public static func encodeResponse(_ response: XPCResponse) throws -> Data {
        guard response.protocolVersion == XPCProtocol.version else {
            throw XPCError.unsupportedVersion(response.protocolVersion)
        }
        let data = try JSONEncoder().encode(response)
        guard data.count <= XPCProtocol.maxMessageBytes else {
            throw XPCError.messageTooLarge(data.count)
        }
        return data
    }

    public static func decodeResponse(_ data: Data, expectedID: UUID) throws -> XPCResponse {
        guard data.count <= XPCProtocol.maxMessageBytes else {
            throw XPCError.messageTooLarge(data.count)
        }
        let decoded: XPCResponse
        do {
            decoded = try JSONDecoder().decode(XPCResponse.self, from: data)
        } catch {
            throw XPCError.malformedMessage
        }
        guard decoded.protocolVersion == XPCProtocol.version else {
            throw XPCError.unsupportedVersion(decoded.protocolVersion)
        }
        guard decoded.requestID == expectedID else {
            throw XPCError.requestIDMismatch
        }
        return decoded
    }
}

/// Abstract transport allowing unit testing without a signed Mach service.
public protocol XPCTransport: Sendable {
    func send(rawRequest: Data, peer: PeerIdentity) async throws -> Data
}
