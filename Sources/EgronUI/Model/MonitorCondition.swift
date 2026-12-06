import Foundation
import EgronCore

/// One condition of the monitor filter: a column, "is" or "is not", and one or more values.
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

    public var id = UUID()
    public var field: Field = .application
    public var isNegated = false
    /// What the person typed, values separated by commas.
    public var text = ""

    public init(field: Field = .application, isNegated: Bool = false, text: String = "") {
        self.field = field; self.isNegated = isNegated; self.text = text
    }

    public var values: [String] {
        text.split(whereSeparator: { $0 == "," || $0 == ";" }).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    /// A condition without values does not filter.
    public var isEmpty: Bool { values.isEmpty }

    public func accepts(_ c: Connection) -> Bool {
        let wanted = values
        guard !wanted.isEmpty else { return true }
        let hit = wanted.contains { matches($0, c) }
        return isNegated ? !hit : hit
    }

    private func matches(_ value: String, _ c: Connection) -> Bool {
        let v = value.lowercased()
        switch field {
        case .application: return c.app.name.lowercased().contains(v) || (c.app.bundleID?.lowercased().contains(v) ?? false)
        case .host: return (c.endpoint.host ?? "").lowercased().contains(v)
        case .address: return c.endpoint.ip.lowercased().contains(v)
        case .port: return Self.ports(value).contains { $0.contains(c.servicePort) }
        case .country:
            guard let geo = c.endpoint.geo else { return v == "unknown" || v == "??" }
            return geo.countryCode.lowercased() == v || geo.country.lowercased() == v || (v.count > 2 && geo.country.lowercased().hasPrefix(v))
        case .transport: return c.endpoint.transport.rawValue == v || c.endpoint.transport.wireProtocol.rawValue == v
        case .direction:
            switch c.direction {
            case .incoming: return ["in", "incoming"].contains(v)
            case .outgoing: return ["out", "outgoing"].contains(v)
            }
        }
    }

    /// "443", "8000-8100" or a service name such as "https".
    static func ports(_ value: String) -> [ClosedRange<UInt16>] {
        if let n = UInt16(value) { return [n...n] }
        let parts = value.split(separator: "-").map { UInt16($0.trimmingCharacters(in: .whitespaces)) }
        if parts.count == 2, let a = parts[0], let b = parts[1], a <= b { return [a...b] }
        return PortServices.ports(named: value).map { $0...$0 }
    }

    public var summary: String { "\(field.title) \(isNegated ? "is not" : "is") \(values.joined(separator: " or "))" }
}
