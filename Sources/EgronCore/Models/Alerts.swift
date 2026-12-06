import Foundation

/// A connection that no rule decided, waiting for the user in Alert mode.
public struct PendingAlert: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var createdAt: Date
    public var app: AppIdentity
    public var endpoint: Endpoint
    public var direction: TrafficDirection
    public var interface: NetworkInterface
    public var pid: Int32?
    public var attemptCount: Int

    public init(id: UUID = UUID(), createdAt: Date = Date(), app: AppIdentity, endpoint: Endpoint,
                direction: TrafficDirection = .outgoing, interface: NetworkInterface = .wifi, pid: Int32? = nil, attemptCount: Int = 1) {
        self.id = id; self.createdAt = createdAt; self.app = app; self.endpoint = endpoint; self.direction = direction
        self.interface = interface; self.pid = pid; self.attemptCount = attemptCount
    }

    /// Alerts with the same key are folded into one and answered together, so the key covers the application, server, port, direction and wire protocol.
    public var dedupeKey: String {
        "\(app.id)|\(endpoint.displayHost)|\(endpoint.port)|\(direction.rawValue)|\(endpoint.transport.wireProtocol.rawValue)"
    }

    public var detailLine: String {
        var s = "\(direction.title), \(endpoint.transport.title) port \(PortServices.display(endpoint.port))"
        if let helper = app.helperName { s += ", via \(helper)" }
        return s
    }

    public var request: ConnectionRequest { ConnectionRequest(app: app, endpoint: endpoint, direction: direction, interface: interface) }
}

/// The user's answer to a `PendingAlert`.
public struct AlertDecision: Sendable, Codable, Hashable {
    public enum ServerScope: String, Sendable, Codable, CaseIterable, Hashable { case host, domain, any }
    public enum PortScope: String, Sendable, Codable, CaseIterable, Hashable { case one, any }
    public enum Remember: String, Sendable, Codable, CaseIterable, Hashable {
        case once, minutes5, minutes15, minutes30, hour, day, week, untilLogout, untilRestart, untilQuit, forever
        public var title: String {
            switch self {
            case .once: "Once"
            case .minutes5: "5 Minutes"
            case .minutes15: "15 Minutes"
            case .minutes30: "30 Minutes"
            case .hour: "1 Hour"
            case .day: "24 Hours"
            case .week: "1 Week"
            case .untilLogout: "Until Logout"
            case .untilRestart: "Until Restart"
            case .untilQuit: "Until Quit"
            case .forever: "Forever"
            }
        }
        /// How long a timed answer's rule lives; nil for the others.
        public var duration: TimeInterval? {
            switch self {
            case .minutes5: 300
            case .minutes15: 900
            case .minutes30: 1_800
            case .hour: 3_600
            case .day: 86_400
            case .week: 604_800
            case .once, .untilLogout, .untilRestart, .untilQuit, .forever: nil
            }
        }
    }

    /// Who decided. Only `.user` is an answer; the others are Egron releasing a connection nobody could be asked about.
    public enum Origin: String, Sendable, Codable, Hashable {
        case user
        case alertsOff
        case queueFull
    }

    public var action: RuleAction
    public var serverScope: ServerScope
    public var portScope: PortScope
    public var remember: Remember
    public var origin: Origin

    public init(action: RuleAction, serverScope: ServerScope = .domain, portScope: PortScope = .one, remember: Remember = .forever,
                origin: Origin = .user) {
        self.action = action; self.serverScope = serverScope; self.portScope = portScope; self.remember = remember; self.origin = origin
    }

    public static func quick(_ action: RuleAction) -> AlertDecision { AlertDecision(action: action) }

    /// The rule this decision creates, or `nil` for `.once` (which only affects the one connection).
    public func makeRule(for alert: PendingAlert, groupID: UUID, now: Date = Date()) -> Rule? {
        guard remember != .once else { return nil }
        let server: ServerMatcher
        switch serverScope {
        case .any: server = .any
        case .host:
            if let h = alert.endpoint.host { server = .host(h) } else if let c = CIDR(alert.endpoint.ip) { server = .cidr(c) } else { server = .any }
        case .domain:
            if let h = alert.endpoint.host { server = .domain(DomainName.baseDomain(of: h)) }
            else if let c = CIDR(alert.endpoint.ip) { server = .cidr(c) } else { server = .any }
        }
        let port: PortMatcher = portScope == .one ? .single(alert.endpoint.port) : .any
        let cond = RuleCondition(app: .app(alert.app.ref()), server: server, port: port, transport: .any,
                                 direction: alert.direction == .incoming ? .incoming : .outgoing)
        let session: RuleLifetime = switch remember {
        case .untilQuit: .untilQuit
        case .untilLogout: .untilLogout
        case .untilRestart: .untilRestart
        default: .forever
        }
        let lifetime: RuleLifetime = remember.duration.map { .until(now.addingTimeInterval($0)) } ?? session
        return Rule(action: action, condition: cond, createdAt: now, lifetime: lifetime, groupID: groupID)
    }

    public func summary(for alert: PendingAlert) -> String {
        let server: String
        switch serverScope {
        case .host: server = alert.endpoint.displayHost
        case .domain: server = alert.endpoint.host.map { "any server in \(DomainName.baseDomain(of: $0))" } ?? alert.endpoint.ip
        case .any: server = "any server"
        }
        let port = portScope == .one ? "on port \(alert.endpoint.port)" : "on any port"
        let dur: String
        switch remember {
        case .once: dur = "for this connection only"
        case .minutes5, .minutes15, .minutes30, .hour, .day, .week: dur = "for \(remember.title.lowercased())"
        case .untilLogout: dur = "until you log out"
        case .untilRestart: dur = "until the next restart"
        case .untilQuit: dur = "until \(alert.app.name) quits"
        case .forever: dur = "from now on"
        }
        return "Your choice applies to \(alert.app.name) → \(server), \(port), \(dur)."
    }
}
