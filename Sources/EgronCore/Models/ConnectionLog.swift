import Foundation

/// One connection attempt as it was decided. Unlike `Connection`, which sums up an application's traffic to one
/// endpoint, the log keeps every opening.
public struct LogEntry: Sendable, Hashable, Identifiable {
    /// Position in the log, assigned when written; 0 before that.
    public var id: Int64
    public var at: Date
    public var appID: String
    public var appName: String
    public var action: RuleAction
    public var host: String
    public var ip: String
    public var port: UInt16
    public var transport: TransportProtocol
    public var direction: TrafficDirection
    public var interface: String
    public var country: String
    public var reason: String

    public init(id: Int64 = 0, at: Date, appID: String, appName: String, action: RuleAction, host: String, ip: String,
                port: UInt16, transport: TransportProtocol, direction: TrafficDirection, interface: String,
                country: String, reason: String) {
        self.id = id; self.at = at; self.appID = appID; self.appName = appName; self.action = action; self.host = host
        self.ip = ip; self.port = port; self.transport = transport; self.direction = direction
        self.interface = interface; self.country = country; self.reason = reason
    }

    public init(_ c: Connection) {
        self.init(at: c.lastSeen, appID: c.app.id, appName: c.app.name, action: c.verdict.action,
                  host: c.endpoint.displayHost, ip: c.endpoint.ip, port: c.endpoint.port, transport: c.endpoint.transport,
                  direction: c.direction, interface: c.interface.name, country: c.endpoint.geo?.countryCode ?? "",
                  reason: c.verdict.reason)
    }

    /// The most entries kept, whatever the retention in days.
    public static let maximumKept = 200_000

    public static func csv(_ entries: [LogEntry]) -> String {
        var text = CSV.line(["time", "action", "application", "host", "address", "port", "protocol", "direction",
                             "interface", "country", "reason"])
        for e in entries {
            text += CSV.line([e.at.formatted(.iso8601), e.action.rawValue, e.appName, e.host, e.ip, String(e.port),
                              e.transport.rawValue, e.direction.rawValue, e.interface, e.country, e.reason])
        }
        return text
    }
}

/// What to show of the log.
/// A column of the log that a filter can name.
public enum LogField: String, Sendable, Codable, CaseIterable, Hashable {
    case application, host, address, port, transport, direction, country, interface, reason

    public var title: String {
        switch self {
        case .application: "Application"
        case .host: "Host"
        case .address: "Address"
        case .port: "Port"
        case .transport: "Protocol"
        case .direction: "Direction"
        case .country: "Country"
        case .interface: "Interface"
        case .reason: "Reason"
        }
    }
}

/// One value a log column must have. Values of the same field are alternatives, different fields all apply.
public struct LogCriterion: Sendable, Codable, Hashable, Identifiable {
    public var field: LogField
    public var value: String
    public var id: String { "\(field.rawValue)=\(value)" }

    public init(field: LogField, value: String) { self.field = field; self.value = value }
}

public extension LogEntry {
    /// The text a filter on `field` compares with.
    func value(of field: LogField) -> String {
        switch field {
        case .application: appName
        case .host: host
        case .address: ip
        case .port: String(port)
        case .transport: transport.rawValue
        case .direction: direction.rawValue
        case .country: country
        case .interface: interface
        case .reason: reason
        }
    }

    /// The same value as people read it.
    func displayValue(of field: LogField) -> String {
        switch field {
        case .transport: transport.title
        case .direction: direction.title
        case .port: PortServices.display(port)
        default: value(of: field)
        }
    }
}

public struct LogQuery: Sendable, Codable, Hashable {
    /// nil shows allowed and blocked.
    public var action: RuleAction?
    /// Matched anywhere in the application name, host, address or port.
    public var text: String
    public var criteria: [LogCriterion]

    public init(action: RuleAction? = nil, text: String = "", criteria: [LogCriterion] = []) {
        self.action = action; self.text = text; self.criteria = criteria
    }

    private enum CodingKeys: String, CodingKey { case action, text, criteria }

    /// Filters saved before criteria existed have none.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        action = try c.decodeIfPresent(RuleAction.self, forKey: .action)
        text = try c.decodeIfPresent(String.self, forKey: .text) ?? ""
        criteria = try c.decodeIfPresent([LogCriterion].self, forKey: .criteria) ?? []
    }

    public func values(of field: LogField) -> [String] { criteria.filter { $0.field == field }.map(\.value) }

    /// Shows only this value of the field.
    public func filtering(_ field: LogField, to value: String) -> LogQuery {
        var copy = self
        copy.criteria.removeAll { $0.field == field }
        copy.criteria.append(LogCriterion(field: field, value: value))
        return copy
    }

    /// Shows this value as well as the ones already chosen for the field.
    public func including(_ field: LogField, _ value: String) -> LogQuery {
        var copy = self
        let criterion = LogCriterion(field: field, value: value)
        if !copy.criteria.contains(criterion) { copy.criteria.append(criterion) }
        return copy
    }

    public func removing(_ criterion: LogCriterion) -> LogQuery {
        var copy = self
        copy.criteria.removeAll { $0 == criterion }
        return copy
    }

    /// Separator between values in the one text a query binds per field; never part of a log value.
    static let separator = "\u{1F}"

    /// `separator + a + separator + b + separator`, or nil when the field is not filtered.
    func bound(_ field: LogField) -> String? {
        let chosen = values(of: field).map { $0.replacingOccurrences(of: Self.separator, with: "") }
        return chosen.isEmpty ? nil : Self.separator + chosen.joined(separator: Self.separator) + Self.separator
    }
}

public struct SavedLogFilter: Sendable, Codable, Hashable, Identifiable {
    public var name: String
    public var query: LogQuery
    public var id: String { name }

    public init(name: String, query: LogQuery) {
        self.name = name; self.query = query
    }
}
