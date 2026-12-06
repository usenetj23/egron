import Foundation

public enum RuleAction: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case allow, deny, ask
    /// Decides nothing: the rule only runs its `RuleExtras` and the rules after it are still looked at.
    case pass
    public var id: String { rawValue }
    public var title: String { self == .pass ? "Continue" : rawValue.capitalized }
    /// Deny 2, ask 1, allow 0: how much an action holds a connection back.
    public var strictness: Int {
        switch self { case .pass: -1; case .allow: 0; case .ask: 1; case .deny: 2 }
    }
}

/// What a rule does besides deciding. Egron runs these while it is open, when a connection the rule matches is seen.
public struct RuleExtras: Sendable, Codable, Hashable {
    /// Adds the server (its name, else its address; always the address for incoming) to this host group.
    public var hostGroupID: UUID?
    /// Adds the application to this application group.
    public var appGroupID: UUID?
    /// Starts a packet capture of the server.
    public var capture: Bool
    /// Posts a notification.
    public var alert: Bool

    public init(hostGroupID: UUID? = nil, appGroupID: UUID? = nil, capture: Bool = false, alert: Bool = false) {
        self.hostGroupID = hostGroupID; self.appGroupID = appGroupID; self.capture = capture; self.alert = alert
    }

    public var isEmpty: Bool { hostGroupID == nil && appGroupID == nil && !capture && !alert }
}

// MARK: - Matchers

public enum AppMatcher: Sendable, Hashable, Codable {
    case any
    case app(AppRef)
    case group(UUID)
    /// macOS background services (`AppleServices.contains`).
    case appleServices

    enum CodingKeys: String, CodingKey { case kind, app, group }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .kind) {
        case "any": self = .any
        case "app": self = .app(try c.decode(AppRef.self, forKey: .app))
        case "group": self = .group(try c.decode(UUID.self, forKey: .group))
        case "appleServices": self = .appleServices
        case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown app matcher \(other)")
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .any: try c.encode("any", forKey: .kind)
        case .app(let a): try c.encode("app", forKey: .kind); try c.encode(a, forKey: .app)
        case .group(let g): try c.encode("group", forKey: .kind); try c.encode(g, forKey: .group)
        case .appleServices: try c.encode("appleServices", forKey: .kind)
        }
    }
}

public enum ServerMatcher: Sendable, Hashable, Codable {
    case any
    case host(String)
    case domain(String)
    /// A single address (/32, /128) or a range.
    case cidr(CIDR)
    /// Any entry of a `HostGroup`.
    case group(UUID)

    enum CodingKeys: String, CodingKey { case kind, value }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let kind = try c.decode(String.self, forKey: .kind)
        if kind == "any" { self = .any; return }
        let value = try c.decode(String.self, forKey: .value)
        switch kind {
        case "host": self = .host(DomainName.normalize(value))
        case "domain": self = .domain(DomainName.normalize(value))
        case "cidr":
            guard let cidr = CIDR(value) else {
                throw DecodingError.dataCorruptedError(forKey: .value, in: c, debugDescription: "Invalid CIDR \(value)")
            }
            self = .cidr(cidr)
        case "group":
            guard let id = UUID(uuidString: value) else {
                throw DecodingError.dataCorruptedError(forKey: .value, in: c, debugDescription: "Invalid host group \(value)")
            }
            self = .group(id)
        default: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown server matcher \(kind)")
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .any: try c.encode("any", forKey: .kind)
        case .host(let h): try c.encode("host", forKey: .kind); try c.encode(h, forKey: .value)
        case .domain(let d): try c.encode("domain", forKey: .kind); try c.encode(d, forKey: .value)
        case .cidr(let r): try c.encode("cidr", forKey: .kind); try c.encode(r.description, forKey: .value)
        case .group(let id): try c.encode("group", forKey: .kind); try c.encode(id.uuidString, forKey: .value)
        }
    }

    /// "any server", "wss-primary.slack.com", "any server in slack.com", "10.0.0.0/8"
    public var phrase: String {
        switch self {
        case .any: "any server"
        case .host(let h): h
        case .domain(let d): "any server in \(d)"
        case .cidr(let r): r.description
        case .group: "a host group"
        }
    }
    public var kindTitle: String {
        switch self {
        case .any: "Any"
        case .host: "Host"
        case .domain: "Domain"
        case .cidr(let r): r.isSingleAddress ? "IP" : "IP range"
        case .group: "Host group"
        }
    }
}

public enum PortMatcher: Sendable, Hashable, Codable {
    case any
    case single(UInt16)
    case range(UInt16, UInt16)
    /// Any entry of a `PortGroup`. The engine reads it as one rule per entry, so it matches nothing by itself.
    case group(UUID)

    public func matches(_ port: UInt16) -> Bool {
        switch self {
        case .any: true
        case .single(let p): p == port
        case .range(let lo, let hi): (min(lo, hi)...max(lo, hi)).contains(port)
        case .group: false
        }
    }
    public var title: String {
        switch self { case .any: "Any"; case .single(let p): "\(p)"; case .range(let a, let b): "\(a)-\(b)"; case .group: "a port group" }
    }

    func covers(_ other: PortMatcher) -> Bool {
        switch (self, other) {
        case (.any, _): true
        case (.single(let a), .single(let b)): a == b
        case (.range(let lo, let hi), .single(let p)): (min(lo, hi)...max(lo, hi)).contains(p)
        case (.range(let lo, let hi), .range(let a, let b)): min(lo, hi) <= min(a, b) && max(lo, hi) >= max(a, b)
        default: false
        }
    }
}

public enum TransportMatcher: String, Sendable, Hashable, Codable, CaseIterable {
    case any, tcp, udp, icmp
    public var title: String { self == .any ? "Any" : rawValue.uppercased() }
    public func matches(_ t: TransportProtocol) -> Bool { self == .any || t.wireProtocol.rawValue == rawValue }
}

public enum DirectionMatcher: String, Sendable, Hashable, Codable, CaseIterable {
    case outgoing, incoming, both
    public var title: String { self == .both ? "Both" : rawValue.capitalized }
    public func matches(_ d: TrafficDirection) -> Bool { self == .both || d.rawValue == rawValue }
}

public enum InterfaceMatcher: Sendable, Hashable, Codable {
    case any
    case kind(NetworkInterface.Kind)
    case named(String)

    public func matches(_ i: NetworkInterface) -> Bool {
        switch self { case .any: true; case .kind(let k): i.kind == k; case .named(let n): i.name == n }
    }
    public var title: String {
        switch self { case .any: "Any interface"; case .kind(let k): k.rawValue.capitalized; case .named(let n): n }
    }

    enum CodingKeys: String, CodingKey { case kind, value }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .kind) {
        case "any": self = .any
        case "kind":
            let raw = try c.decode(String.self, forKey: .value)
            guard let k = NetworkInterface.Kind(rawValue: raw) else {
                throw DecodingError.dataCorruptedError(forKey: .value, in: c, debugDescription: "Unknown interface kind")
            }
            self = .kind(k)
        case "named": self = .named(try c.decode(String.self, forKey: .value))
        case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown interface matcher \(other)")
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .any: try c.encode("any", forKey: .kind)
        case .kind(let k): try c.encode("kind", forKey: .kind); try c.encode(k.rawValue, forKey: .value)
        case .named(let n): try c.encode("named", forKey: .kind); try c.encode(n, forKey: .value)
        }
    }
}

public struct RuleCondition: Sendable, Hashable, Codable {
    public var app: AppMatcher
    public var server: ServerMatcher
    public var port: PortMatcher
    public var transport: TransportMatcher
    public var direction: DirectionMatcher
    public var interface: InterfaceMatcher
    /// Geographic scope: the rule only applies when the remote address resolves to
    /// one of (or none of) the listed ISO 3166 alpha-2 country codes.
    public var geo: GeoMatcher

    public init(app: AppMatcher = .any, server: ServerMatcher = .any, port: PortMatcher = .any, transport: TransportMatcher = .any,
                direction: DirectionMatcher = .outgoing, interface: InterfaceMatcher = .any, geo: GeoMatcher = .any) {
        self.app = app; self.server = server; self.port = port; self.transport = transport
        self.direction = direction; self.interface = interface; self.geo = geo
    }

    private enum CodingKeys: String, CodingKey {
        case app, server, port, transport, direction, interface, geo
    }

    /// Tolerant decoding: conditions saved before geo conditions existed decode as `.any`.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(app: try c.decode(AppMatcher.self, forKey: .app),
                  server: try c.decode(ServerMatcher.self, forKey: .server),
                  port: try c.decode(PortMatcher.self, forKey: .port),
                  transport: try c.decode(TransportMatcher.self, forKey: .transport),
                  direction: try c.decodeIfPresent(DirectionMatcher.self, forKey: .direction) ?? .outgoing,
                  interface: try c.decodeIfPresent(InterfaceMatcher.self, forKey: .interface) ?? .any,
                  geo: try c.decodeIfPresent(GeoMatcher.self, forKey: .geo) ?? .any)
    }
}

/// Where a rule applies, geographically. `.countries` matches connections whose remote
/// address resolves to one of the listed codes; `.except` matches every country except
/// the listed ones. Codes are ISO 3166 alpha-2, upper-case.
public enum GeoMatcher: Sendable, Hashable, Codable {
    case any
    case countries([String])
    case except([String])

    public var codes: [String] {
        switch self { case .any: []; case .countries(let list), .except(let list): list }
    }

    public var isExclusion: Bool { if case .except = self { true } else { false } }

    /// Phrase for rule titles and the rule list: “from PL, DE” / “except CN”.
    public var phrase: String? {
        switch self {
        case .any: nil
        case .countries(let codes): codes.isEmpty ? nil : "from " + codes.joined(separator: ", ")
        case .except(let codes): codes.isEmpty ? nil : "except " + codes.joined(separator: ", ")
        }
    }
}

// MARK: - Specificity

/// How narrowly a condition targets a connection. Compared lexicographically in the order the fields are declared:
/// server first, then port, then application, then the remaining conditions. See docs/RULES.md.
public struct Specificity: Sendable, Hashable, Comparable {
    /// host / single IP = 4, domain = 3, CIDR = 2, any = 0.
    public var serverRank: Int
    /// Tie-break inside a rank: more domain labels / longer prefix is narrower.
    public var serverDetail: Int
    /// single port = 2, range = 1, any = 0.
    public var portRank: Int
    /// specific app = 2, app group or Apple services = 1, any app = 0.
    public var appRank: Int
    public var extras: Int

    public static func < (l: Specificity, r: Specificity) -> Bool {
        (l.serverRank, l.serverDetail, l.portRank, l.appRank, l.extras) < (r.serverRank, r.serverDetail, r.portRank, r.appRank, r.extras)
    }
}

extension RuleCondition {
    public var specificity: Specificity {
        let serverRank: Int, detail: Int
        switch server {
        case .any: (serverRank, detail) = (0, 0)
        case .host: (serverRank, detail) = (4, 0)
        case .cidr(let c): (serverRank, detail) = c.isSingleAddress ? (4, 0) : (2, c.prefixLength)
        case .domain(let d): (serverRank, detail) = (3, DomainName.labelCount(d))
        // The engine ranks by the entry that matched; this stands for the group where no connection is at hand.
        case .group: (serverRank, detail) = (3, 0)
        }
        let portRank: Int
        switch port { case .any: portRank = 0; case .range, .group: portRank = 1; case .single: portRank = 2 }
        let appRank: Int
        switch app { case .any: appRank = 0; case .group, .appleServices: appRank = 1; case .app: appRank = 2 }
        var extras = 0
        if transport != .any { extras += 1 }
        if direction != .both { extras += 1 }
        if interface != .any { extras += 1 }
        if geo != .any { extras += 1 }
        return Specificity(serverRank: serverRank, serverDetail: detail, portRank: portRank, appRank: appRank, extras: extras)
    }
}

// MARK: - Lifetime

public enum RuleLifetime: Sendable, Hashable, Codable {
    case forever
    case untilQuit
    case untilRestart
    /// Ends with the login session it was made in.
    case untilLogout
    case until(Date)

    public func isExpired(at now: Date) -> Bool {
        if case .until(let d) = self { return d <= now }
        return false
    }
    /// How long a timed rule still has, rounded up. Nil for other lifetimes and once it has expired.
    public func timeLeft(at now: Date) -> String? {
        guard case .until(let end) = self, end > now else { return nil }
        let minutes = Int((end.timeIntervalSince(now) / 60).rounded(.up))
        if minutes < 60 { return "\(minutes) min left" }
        let hours = (minutes + 59) / 60
        if hours < 48 { return "\(hours) h left" }
        return "\((hours + 23) / 24) days left"
    }
    public var title: String {
        switch self {
        case .forever: "Forever"
        case .untilQuit: "Until Quit"
        case .untilRestart: "Until Restart"
        case .untilLogout: "Until Logout"
        case .until(let d): "Until " + d.formatted(date: .abbreviated, time: .shortened)
        }
    }

    enum CodingKeys: String, CodingKey { case kind, date }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        switch try c.decode(String.self, forKey: .kind) {
        case "forever": self = .forever
        case "untilQuit": self = .untilQuit
        case "untilRestart": self = .untilRestart
        case "untilLogout": self = .untilLogout
        case "until": self = .until(try c.decode(Date.self, forKey: .date))
        case let other: throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "Unknown lifetime \(other)")
        }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .forever: try c.encode("forever", forKey: .kind)
        case .untilQuit: try c.encode("untilQuit", forKey: .kind)
        case .untilRestart: try c.encode("untilRestart", forKey: .kind)
        case .untilLogout: try c.encode("untilLogout", forKey: .kind)
        case .until(let d): try c.encode("until", forKey: .kind); try c.encode(d, forKey: .date)
        }
    }
}

// MARK: - Group & rule

public enum GroupColor: String, Sendable, Codable, CaseIterable, Hashable {
    case blue, purple, orange, gray, green, red, teal, pink, indigo, yellow
}

public struct RuleGroup: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var color: GroupColor
    public var isEnabled: Bool
    public var sortOrder: Int

    public init(id: UUID = UUID(), name: String, color: GroupColor = .blue, isEnabled: Bool = true, sortOrder: Int = 0) {
        self.id = id; self.name = name; self.color = color; self.isEnabled = isEnabled; self.sortOrder = sortOrder
    }
}

public struct Rule: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    /// User-chosen name. Empty means "use the generated title".
    public var name: String
    public var notes: String
    public var action: RuleAction
    public var condition: RuleCondition
    public var isEnabled: Bool
    public var createdAt: Date
    /// When the user last changed the rule itself — an edit, a new action, the enable
    /// toggle. Match statistics are usage, not a change, so noteMatch never touches
    /// this. nil = never changed since creation.
    public var modifiedAt: Date?
    public var lastMatchedAt: Date?
    public var matchCount: Int
    public var lifetime: RuleLifetime
    public var groupID: UUID
    /// Position inside its group (lower first). Used for display only; precedence never depends on it.
    public var sortOrder: Int
    /// Set when this rule is an "allowed exception" to a blocklist.
    public var exceptionForBlocklistID: UUID?
    /// A priority rule beats every rule that is not one, and every blocklist entry, whatever its specificity.
    /// Between priority rules the usual precedence applies. Alerts never create them.
    public var isPriority: Bool
    /// Set when the app created the rule on the user's behalf (an alert answer auto-made a rule) and the user has
    /// not reviewed it yet. Unapproved rules still decide connections — the flag is a review queue, not a filter —
    /// and "Approve" clears it (LuLu's "Mark new rules as unapproved", adapted: we only mark auto-made rules).
    public var isUnapproved: Bool
    public var extras: RuleExtras?

    public init(id: UUID = UUID(), name: String = "", notes: String = "", action: RuleAction, condition: RuleCondition,
                isEnabled: Bool = true, createdAt: Date = Date(), modifiedAt: Date? = nil,
                lastMatchedAt: Date? = nil, matchCount: Int = 0, lifetime: RuleLifetime = .forever, groupID: UUID,
                sortOrder: Int = 0, exceptionForBlocklistID: UUID? = nil, isPriority: Bool = false,
                isUnapproved: Bool = false, extras: RuleExtras? = nil) {
        self.id = id; self.name = name; self.notes = notes; self.action = action; self.condition = condition
        self.isEnabled = isEnabled; self.createdAt = createdAt; self.modifiedAt = modifiedAt
        self.lastMatchedAt = lastMatchedAt; self.matchCount = matchCount; self.lifetime = lifetime; self.groupID = groupID
        self.sortOrder = sortOrder; self.exceptionForBlocklistID = exceptionForBlocklistID; self.isPriority = isPriority
        self.isUnapproved = isUnapproved
        self.extras = extras
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, notes, action, condition, isEnabled, createdAt, modifiedAt, lastMatchedAt, matchCount, lifetime, groupID, sortOrder
        case exceptionForBlocklistID, isPriority, isUnapproved, extras
    }

    /// Tolerant decoding: rules saved before priority existed are not priority rules; rules saved before the
    /// review queue existed are approved.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name),
                  notes: try c.decode(String.self, forKey: .notes), action: try c.decode(RuleAction.self, forKey: .action),
                  condition: try c.decode(RuleCondition.self, forKey: .condition), isEnabled: try c.decode(Bool.self, forKey: .isEnabled),
                  createdAt: try c.decode(Date.self, forKey: .createdAt),
                  modifiedAt: try c.decodeIfPresent(Date.self, forKey: .modifiedAt),
                  lastMatchedAt: try c.decodeIfPresent(Date.self, forKey: .lastMatchedAt),
                  matchCount: try c.decode(Int.self, forKey: .matchCount), lifetime: try c.decode(RuleLifetime.self, forKey: .lifetime),
                  groupID: try c.decode(UUID.self, forKey: .groupID), sortOrder: try c.decode(Int.self, forKey: .sortOrder),
                  exceptionForBlocklistID: try c.decodeIfPresent(UUID.self, forKey: .exceptionForBlocklistID),
                  isPriority: try c.decodeIfPresent(Bool.self, forKey: .isPriority) ?? false,
                  isUnapproved: try c.decodeIfPresent(Bool.self, forKey: .isUnapproved) ?? false,
                  extras: try c.decodeIfPresent(RuleExtras.self, forKey: .extras))
    }

    public func title(appGroups: [AppGroup] = []) -> String {
        let who: String
        switch condition.app {
        case .any: who = "all"
        case .app(let a): who = a.name
        case .group(let id): who = (appGroups.first { $0.id == id }?.name ?? "app group") + " (group)"
        case .appleServices: who = AppleServices.title
        }
        return "\(action.title) \(who) → \(condition.server.phrase)"
            + (condition.geo.phrase.map { " \($0)" } ?? "")
    }

    public func displayName(appGroups: [AppGroup] = []) -> String { name.isEmpty ? title(appGroups: appGroups) : name }
}
