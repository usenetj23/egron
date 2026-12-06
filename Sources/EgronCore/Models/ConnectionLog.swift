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
public struct LogQuery: Sendable, Codable, Hashable {
    /// nil shows allowed and blocked.
    public var action: RuleAction?
    /// Matched anywhere in the application name, host, address or port.
    public var text: String

    public init(action: RuleAction? = nil, text: String = "") {
        self.action = action; self.text = text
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
