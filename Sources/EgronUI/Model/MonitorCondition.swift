import Foundation
import EgronCore

/// One condition of the monitor filter: a column, an operator and one or more values.
/// Values of one condition are alternatives (https, http), different conditions all apply.
public struct MonitorCondition: Equatable, Sendable, Identifiable, Hashable {
    public enum Field: String, CaseIterable, Sendable, Identifiable {
        case application, host, address, port, country, transport, direction
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .application: "Application"
            case .host: "Host"
            case .address: "Address"
            case .port: "Port"
            case .country: "Country"
            case .transport: "Protocol"
            case .direction: "Direction"
            }
        }
        /// What can be asked of the column: text columns also match parts, the others only a value or not.
        public var operators: [Operator] {
            switch self {
            case .application, .host, .address: Operator.allCases
            case .port, .country, .transport, .direction: [.equals, .notEquals]
            }
        }
        public var example: String {
            switch self {
            case .application: "Safari, Zen"
            case .host: "github.com"
            case .address: "151.101."
            case .port: "https, 8000-8100"
            case .country: "PL, Germany"
            case .transport: "tcp, udp, quic"
            case .direction: "incoming"
            }
        }
    }

    public enum Operator: String, CaseIterable, Sendable, Identifiable {
        case equals, notEquals, contains, notContains, startsWith, endsWith
        public var id: String { rawValue }
        public var title: String {
            switch self {
            case .equals: "is"
            case .notEquals: "is not"
            case .contains: "contains"
            case .notContains: "does not contain"
            case .startsWith: "starts with"
            case .endsWith: "ends with"
            }
        }
        var isNegative: Bool { self == .notEquals || self == .notContains }
    }

    public var id = UUID()
    public var field: Field = .application
    public var op: Operator = .equals
    /// What the person typed or chose, values separated by commas.
    public var text = ""

    public init(field: Field = .application, op: Operator = .equals, text: String = "") {
        self.field = field; self.op = op; self.text = text
    }

    public var values: [String] {
        text.split(whereSeparator: { $0 == "," || $0 == ";" }).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// A condition without values does not filter.
    public var isEmpty: Bool { values.isEmpty }

    public func accepts(_ c: Connection) -> Bool {
        let wanted = values
        guard !wanted.isEmpty else { return true }
        let hit = wanted.contains { matches($0.lowercased(), c) }
        return op.isNegative ? !hit : hit
    }

    private func matches(_ v: String, _ c: Connection) -> Bool {
        if field == .port, op == .equals || op == .notEquals { return Self.ports(v).contains { $0.contains(c.servicePort) } }
        let candidates = Self.candidates(field, c)
        switch op {
        case .equals, .notEquals: return candidates.contains(v)
        case .contains, .notContains: return candidates.contains { $0.contains(v) }
        case .startsWith: return candidates.contains { $0.hasPrefix(v) }
        case .endsWith: return candidates.contains { $0.hasSuffix(v) }
        }
    }

    /// The texts of a connection a value is compared with, lower case.
    static func candidates(_ field: Field, _ c: Connection) -> [String] {
        switch field {
        case .application: [c.app.name.lowercased()] + (c.app.bundleID.map { [$0.lowercased()] } ?? [])
        case .host: [(c.endpoint.host ?? "").lowercased()]
        case .address: [c.endpoint.ip.lowercased()]
        case .port: [String(c.servicePort)]
        case .country:
            c.endpoint.geo.map { [$0.countryCode.lowercased(), $0.country.lowercased()] } ?? ["unknown", "??"]
        case .transport: [c.endpoint.transport.rawValue, c.endpoint.transport.wireProtocol.rawValue]
        case .direction: c.direction == .incoming ? ["incoming", "in"] : ["outgoing", "out"]
        }
    }

    /// "443", "8000-8100" or a service name such as "https".
    static func ports(_ value: String) -> [ClosedRange<UInt16>] {
        if let n = UInt16(value) { return [n...n] }
        let parts = value.split(separator: "-").map { UInt16($0.trimmingCharacters(in: .whitespaces)) }
        if parts.count == 2, let a = parts[0], let b = parts[1], a <= b { return [a...b] }
        return PortServices.ports(named: value).map { $0...$0 }
    }

    public var summary: String { "\(field.title) \(op.title) \(values.joined(separator: " or "))" }

    /// The value the condition takes from this connection, and how it reads, for the right-click menu. Nil when it has none.
    public static func value(of field: Field, in c: Connection) -> (value: String, display: String)? {
        switch field {
        case .application: return (c.app.name, c.app.name)
        case .host: return c.endpoint.host.map { ($0, $0) }
        case .address: return (c.endpoint.ip, c.endpoint.ip)
        case .port: return (String(c.servicePort), PortServices.display(c.servicePort))
        case .country:
            guard let geo = c.endpoint.geo, !geo.isLocal, geo.countryCode != "??" else { return nil }
            return (geo.countryCode, geo.country)
        case .transport: return (c.endpoint.transport.rawValue, c.endpoint.transport.title)
        case .direction: return (c.direction.rawValue, c.direction.title)
        }
    }
}

extension AppModel {
    /// Adds "field is value" (or "is not"). Another "is" on the same field gets the value as an alternative.
    public func addMonitorCondition(_ field: MonitorCondition.Field, _ op: MonitorCondition.Operator = .equals, value: String) {
        if let i = monitorFilter.conditions.firstIndex(where: { $0.field == field && $0.op == op }) {
            if !monitorFilter.conditions[i].values.contains(where: { $0.caseInsensitiveCompare(value) == .orderedSame }) {
                monitorFilter.conditions[i].text = (monitorFilter.conditions[i].values + [value]).joined(separator: ", ")
            }
        } else {
            monitorFilter.conditions.append(MonitorCondition(field: field, op: op, text: value))
        }
    }

    /// Saves what the editor sheet built: a new condition or a changed one.
    public func saveMonitorCondition(_ condition: MonitorCondition) {
        if let i = monitorFilter.conditions.firstIndex(where: { $0.id == condition.id }) {
            monitorFilter.conditions[i] = condition
        } else {
            monitorFilter.conditions.append(condition)
        }
    }

    /// What the person can pick for a column, from the connections in the monitor's range.
    public func monitorChoices(for field: MonitorCondition.Field) -> [(value: String, title: String)] {
        let seen = connectionsSince(Date().addingTimeInterval(-monitorRange.duration))
        var counts: [String: (title: String, n: Int)] = [:]
        for c in seen {
            guard let item = MonitorCondition.value(of: field, in: c), field != .address else { continue }
            let key = field == .host ? DomainName.baseDomain(of: item.value) : item.value
            let title = field == .country ? "\(CountryFlagText.emoji(item.value)) \(item.display)" : (field == .host ? key : item.display)
            counts[key] = (title, (counts[key]?.n ?? 0) + 1)
        }
        let sorted = counts.sorted { ($1.value.n, $0.key) < ($0.value.n, $1.key) }.prefix(60)
        return field == .country || field == .application || field == .transport || field == .direction
            ? sorted.map { ($0.key, $0.value.title) }.sorted { $0.1.localizedCaseInsensitiveCompare($1.1) == .orderedAscending }
            : sorted.map { ($0.key, $0.value.title) }
    }
}
