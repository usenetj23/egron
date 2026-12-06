import Foundation

/// What the user wants done with one kind of finding, on top of detecting it.
public struct DetectionPolicy: Sendable, Codable, Hashable {
    public enum Block: String, Sendable, Codable, CaseIterable, Hashable {
        case none, day, forever
    }

    /// Replaces the detector's severity; nil keeps it.
    public var priority: AlertSeverity?
    /// Deny the host the finding is about.
    public var block: Block
    public var notify: Bool
    public var webhook: Bool

    public init(priority: AlertSeverity? = nil, block: Block = .none, notify: Bool = false, webhook: Bool = false) {
        self.priority = priority; self.block = block; self.notify = notify; self.webhook = webhook
    }

    /// The server to deny for a finding about `entity`, or nil when it is not safe to block on a detector's word:
    /// anything on the local network (the router, a printer), a bare name, or something that is not a host at all.
    public static func blockTarget(_ entity: String) -> ServerMatcher? {
        if let address = IPAddress(entity) {
            return address.isLocalNetwork ? nil : CIDR(entity).map(ServerMatcher.cidr)
        }
        let name = DomainName.normalize(entity)
        guard DomainName.isValid(name), name.contains("."), !name.hasSuffix(".local"), name != "localhost.localdomain" else { return nil }
        return .host(name)
    }
}
