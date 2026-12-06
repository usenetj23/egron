import Foundation
import EgronCore

public enum ConnectionGrouping: String, CaseIterable, Sendable, Hashable, Identifiable {
    case apps, domains, countries
    public var id: String { rawValue }
    public var title: String { rawValue.capitalized }
}

public struct ConnectionGroup: Identifiable, Hashable, Sendable {
    public var id: String
    public var grouping: ConnectionGrouping
    public var title: String
    public var app: AppIdentity?
    public var countryCode: String?
    public var connections: [Connection]
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public var totalConnections: Int
    public var lastSeen: Date
    public var isLive: Bool
    public var verdict: RuleBadge.Kind
    public var locationSummary: String
}

public struct MatchedRuleInfo: Hashable, Sendable {
    public var title: String
    public var meta: String
    public var ruleID: UUID?
    public var blocklistID: UUID?
    public var action: RuleAction
}

public struct ApplicationSummary: Identifiable, Hashable, Sendable {
    public var id: String { app.id }
    public var app: AppIdentity
    /// Rules that name this app or an application group containing it. Rules for every app are not counted.
    public var ruleCount: Int
    public var flowCount: Int
    public var totalConnections: Int
    public var allowedCount: Int
    public var deniedCount: Int
    public var bytesSent: UInt64
    public var bytesReceived: UInt64
    public var lastSeen: Date?
    public var isLive: Bool
    public var verdict: RuleBadge.Kind
}

/// One place on the map: a city, or a whole country when the GeoIP database only knows countries. `id` is `GeoLocation.id`.
public struct MapPin: Identifiable, Hashable, Sendable {
    public var id: String
    public var city: String
    public var region: String? = nil
    public var country: String
    public var countryCode: String
    public var latitude: Double
    public var longitude: Double
    public var connections: Int
    public var denied: Int
    public var allDenied: Bool { connections > 0 && denied >= connections }
    public var hasCity: Bool { !city.isEmpty }
    /// "Springfield, Illinois" or "Paris"; the country name when no city is known.
    public var placeName: String {
        guard hasCity else { return country }
        if let region, region != city { return "\(city), \(region)" }
        return city
    }
}

public enum BlocklistCheck: Hashable, Sendable {
    case empty
    case blocked(listName: String, entry: String)
    case onDisabledList(listName: String)
    case clear
}

public struct ModelError: Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var title: String
    public var message: String
}

public struct RulesImportSummary: Hashable, Sendable {
    public var addedRules: Int
    public var skippedRules: Int
    public var addedGroups: Int
    /// What happened to the file's rule evaluation, when there is something to say.
    public var evaluationNote: String? = nil
}

public enum RulesImportMode: Sendable { case merge, replace }

/// What the rule editor sheet edits. Present with `AppModel.presentRuleEditor...`, commit with `commitRuleEditor`.
public struct RuleEditorRequest: Identifiable, Hashable, Sendable {
    public var id = UUID()
    public var rule: Rule
    public var isNew: Bool
    public var context: String?
    /// Committing answers it and its folded duplicates with the rule's action; cancelling leaves it pending.
    public var alert: PendingAlert?
    public var title: String { isNew ? "New Rule" : "Edit Rule" }
}

public enum MonitorDecision: String, CaseIterable, Sendable, Hashable, Identifiable {
    case all, allowed, denied, undecided
    public var id: String { rawValue }
    public var title: String { switch self { case .all: "All Rules"; case .allowed: "Allowed"; case .denied: "Denied"; case .undecided: "Undecided" } }
}

public struct MonitorFilter: Equatable, Sendable {
    public enum Direction: String, CaseIterable, Sendable, Hashable, Identifiable {
        case all, outgoing, incoming
        public var id: String { rawValue }
        public var title: String { switch self { case .all: "Both Directions"; case .outgoing: "Outgoing"; case .incoming: "Incoming" } }
    }

    public var decision: MonitorDecision = .all
    public var liveOnly = false
    public var direction: Direction = .all
    public var transports: Set<TransportProtocol> = []
    /// Country codes to show, empty for all.
    public var countries: Set<String> = []
    /// Conditions built by the person, all of which apply.
    public var conditions: [MonitorCondition] = []

    public init() {}

    public var isActive: Bool {
        var plain = self
        plain.conditions = conditions.filter { !$0.isEmpty }
        return plain != MonitorFilter()
    }

    public func accepts(_ c: Connection) -> Bool {
        switch decision {
        // Undecided depends on the rules, so the monitor applies it (`AppModel.undecidedIDs`).
        case .all, .undecided: break
        case .allowed: if c.isDenied { return false }
        case .denied: if !c.isDenied { return false }
        }
        if liveOnly && !c.isLive { return false }
        switch direction {
        case .all: break
        case .outgoing: if c.direction != .outgoing { return false }
        case .incoming: if c.direction != .incoming { return false }
        }
        if !transports.isEmpty && !transports.contains(c.endpoint.transport) { return false }
        if !countries.isEmpty && !countries.contains(c.endpoint.geo?.countryCode ?? "??") { return false }
        for condition in conditions where !condition.accepts(c) { return false }
        return true
    }
}

/// Which listed connections wait for a rule, valid for one configuration and a short time.
struct UndecidedCache {
    var fingerprint = 0
    var computedAt = Date.distantPast
    var byID: [String: Bool] = [:]
}

/// Valid for one rules revision and a short time, since expiry depends on the clock.
struct AnalysisCache {
    var revision = -1
    var computedAt = Date.distantPast
    var suggestions: [RuleSuggestion]?
    var byRule: [UUID: RuleSuggestionKind] = [:]
    var explanations: [UUID: String] = [:]
}

struct TrafficCache {
    struct Key: Hashable { var range: TrafficRange; var appID: String? }
    var version = -1
    var reports: [Key: TrafficReport] = [:]
    var appChoices: [TrafficRange: [AppIdentity]] = [:]
}

/// The location column of a group of connections: one city when they all share it, else the country, else a count.
nonisolated enum GroupLocation {
    static func text(for connections: [Connection], groupedByCountry: Bool) -> String {
        let geos = connections.compactMap(\.endpoint.geo)
        let cities = Set(geos.filter(\.hasCity).map(\.id))
        if groupedByCountry {
            let n = connections.count
            var text = "\(n) \(n == 1 ? "server" : "servers")"
            if cities.count > 1 { text += ", \(cities.count) cities" }
            return text
        }
        let countries = Set(geos.map(\.countryCode))
        if countries.count > 1 { return "\(countries.count) countries" }
        guard let first = geos.first else { return "Unknown" }
        if first.isLocal { return "Local network" }
        if cities.count == 1, geos.count == connections.count, geos.allSatisfy({ $0.id == first.id }) { return first.shortName }
        return first.country
    }
}
