import Foundation

/// A named list of ports a rule can name at once. An entry is a port ("443"), a range ("8000-8100"), a service name
/// from the catalog ("https", all the ports of that name), each optionally for one protocol ("tcp:443", "443/udp").
public struct PortGroup: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var entries: [String]

    public init(id: UUID = UUID(), name: String, entries: [String] = []) {
        self.id = id; self.name = name; self.entries = entries
    }

    public static let maxEntries = 1_000

    /// A run of ports for one protocol, the way a rule would name it.
    public struct Item: Sendable, Hashable {
        public var low: UInt16
        public var high: UInt16
        public var transport: TransportMatcher

        public var matcher: PortMatcher { low == high ? .single(low) : .range(low, high) }
    }

    public enum EntryKind: String, Sendable, CaseIterable {
        case port = "Port", range = "Range", service = "Service"
    }

    /// What an entry stands for. Empty when the text is none of the accepted forms.
    public static func items(for entry: String) -> [Item] {
        var transport = TransportMatcher.any
        var spec: String?
        for token in entry.lowercased().split(whereSeparator: { $0 == ":" || $0 == "/" || $0 == " " }).map(String.init) {
            if let t = TransportMatcher(rawValue: token), t == .tcp || t == .udp { transport = t } else if spec == nil { spec = token } else { return [] }
        }
        guard let spec else { return [] }
        if let port = port(spec) { return [Item(low: port, high: port, transport: transport)] }
        let ends = spec.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
        if ends.count == 2, let a = port(ends[0]), let b = port(ends[1]), a <= b {
            return [Item(low: a, high: b, transport: transport)]
        }
        return PortServices.ports(named: spec).map { Item(low: $0, high: $0, transport: transport) }
    }

    private static func port(_ text: String) -> UInt16? {
        guard let n = UInt16(text), n >= 1 else { return nil }
        return n
    }

    public static func kind(of entry: String) -> EntryKind? {
        let found = items(for: entry)
        guard let first = found.first else { return nil }
        let isNumbers = entry.lowercased().allSatisfy { $0.isNumber || "-:/ tcpud".contains($0) }
        if !isNumbers { return .service }
        return first.low == first.high ? .port : .range
    }

    public static func isValid(_ entry: String) -> Bool { !items(for: entry).isEmpty }

    public var items: [Item] { entries.flatMap(Self.items(for:)) }
}
