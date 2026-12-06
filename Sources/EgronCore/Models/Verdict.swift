import Foundation

/// The outcome of evaluating a connection against the rules.
public struct Verdict: Sendable, Codable, Hashable {
    public enum Source: Sendable, Codable, Hashable {
        case rule(UUID)
        case blocklist(id: UUID, entry: String)
        case modeDefault(OperatingMode)
        case incomingDefault
        /// The user answered an alert with "Once": applies to that connection only, no rule exists.
        case oneTimeDecision
        case filterDisabled
        /// Traffic the Mac needs to join a network (the system DHCP client), never filtered.
        case systemEssential
        /// An incoming connection no rule decides, from the local network (Settings can switch this off).
        case localNetworkIncoming
        /// Allowed because protection was paused (`FilterPause`).
        case paused
        /// Decided by Lockdown (panic mode): only Allow rules, the local network and system essentials pass.
        case lockdown
    }

    public var action: RuleAction
    public var source: Source
    public var reason: String

    public init(action: RuleAction, source: Source, reason: String) {
        self.action = action; self.source = source; self.reason = reason
    }

    public var matchedRuleID: UUID? { if case .rule(let id) = source { id } else { nil } }
    public var matchedBlocklistID: UUID? { if case .blocklist(let id, _) = source { id } else { nil } }
    public var isExplicit: Bool { matchedRuleID != nil || matchedBlocklistID != nil }
}

/// The attributes of a connection attempt that rules are evaluated against.
public struct ConnectionRequest: Sendable, Hashable {
    public var app: AppIdentity
    public var host: String?
    public var ip: String?
    public var port: UInt16
    public var transport: TransportProtocol
    public var direction: TrafficDirection
    public var interface: NetworkInterface
    /// The remote address is inside a subnet of one of this Mac's own network interfaces.
    public var onLocalSubnet: Bool

    public init(app: AppIdentity, host: String?, ip: String?, port: UInt16, transport: TransportProtocol = .tcp,
                direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi, onLocalSubnet: Bool = false) {
        self.app = app; self.host = host.map(DomainName.normalize); self.ip = ip; self.port = port
        self.transport = transport; self.direction = direction; self.interface = interface; self.onLocalSubnet = onLocalSubnet
    }

    /// Private, link-local, loopback, multicast (Bonjour) or broadcast, or inside one of this Mac's own subnets.
    public var isFromLocalNetwork: Bool {
        onLocalSubnet || (ip.flatMap(IPAddress.init)?.isLocalNetwork ?? false)
    }

    public init(app: AppIdentity, endpoint: Endpoint, direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi) {
        self.init(app: app, host: endpoint.host, ip: endpoint.ip, port: endpoint.port, transport: endpoint.transport,
                  direction: direction, interface: interface, onLocalSubnet: endpoint.onLocalSubnet ?? false)
    }
}
