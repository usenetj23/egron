import Foundation

/// What a packet capture should record: interface, limits and a filter built from typed fields.
///
/// The result goes into a command run as root, so no free text survives `filterExpression()`: every value is
/// parsed (address, number, known keyword) and written back from the parsed form.
public struct CaptureSpec: Sendable, Codable, Hashable {
    /// One filter field: comma separated values, matched as "any of", optionally negated.
    public struct Field: Sendable, Codable, Hashable {
        public var values: String
        public var negated: Bool
        public init(values: String = "", negated: Bool = false) {
            self.values = values; self.negated = negated
        }

        var items: [String] {
            values.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
    }

    public enum Invalid: Error, Equatable, Sendable {
        case interface
        case duration
        case packetCount
        case packetSize
        case transport(String)
        case networkProtocol(String)
        case host(String)
        case mac(String)
        case port(String)
        case macNeedsInterface

        public var message: String {
            switch self {
            case .interface: "That is not an interface name."
            case .duration: "The duration must be between 1 and \(CaptureSpec.maximumSeconds) seconds."
            case .packetCount: "The packet limit cannot be negative."
            case .packetSize: "The packet size limit must be between 0 and \(CaptureSpec.maximumSnaplen)."
            case .transport(let v): "“\(v)” is not a transport protocol. Use \(CaptureSpec.transportNames.joined(separator: ", "))."
            case .networkProtocol(let v): "“\(v)” is not a network protocol. Use \(CaptureSpec.networkNames.joined(separator: ", "))."
            case .host(let v): "“\(v)” is not an IP address or network."
            case .mac(let v): "“\(v)” is not a MAC address."
            case .port(let v): "“\(v)” is not a port or port range."
            case .macNeedsInterface: "A MAC address filter needs one interface, not all of them."
            }
        }
    }

    public static let anyInterface = "any"
    public static let maximumSeconds = 3600
    public static let maximumSnaplen = 262_144
    public static let transportNames = ["tcp", "udp", "icmp", "icmp6", "esp"]
    public static let networkNames = ["ip", "ip6", "arp"]

    public var interface: String
    public var seconds: Int
    /// 0 keeps no limit.
    public var maxPackets: Int
    /// Bytes kept of each packet; 0 keeps whole packets.
    public var snaplen: Int
    public var transports: Field
    public var networks: Field
    public var hosts: Field
    public var macs: Field
    public var ports: Field

    public init(interface: String = anyInterface, seconds: Int = 60, maxPackets: Int = 1000, snaplen: Int = 0,
                transports: Field = Field(), networks: Field = Field(), hosts: Field = Field(),
                macs: Field = Field(), ports: Field = Field()) {
        self.interface = interface; self.seconds = seconds; self.maxPackets = maxPackets; self.snaplen = snaplen
        self.transports = transports; self.networks = networks; self.hosts = hosts; self.macs = macs; self.ports = ports
    }

    /// The interfaces this Mac has now, by name.
    public static func systemInterfaces() -> [String] {
        guard let list = if_nameindex() else { return [] }
        defer { if_freenameindex(list) }
        var names: [String] = []
        var i = 0
        while list[i].if_index != 0, let name = list[i].if_name {
            names.append(String(cString: name))
            i += 1
        }
        return names.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }

    public func validate() throws(Invalid) {
        _ = try filterExpression()
        let letters = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789")
        guard !interface.isEmpty, interface.count <= 15, interface.unicodeScalars.allSatisfy(letters.contains) else { throw .interface }
        guard (1...Self.maximumSeconds).contains(seconds) else { throw .duration }
        guard maxPackets >= 0 else { throw .packetCount }
        guard (0...Self.maximumSnaplen).contains(snaplen) else { throw .packetSize }
        if !macs.items.isEmpty, interface == Self.anyInterface { throw .macNeedsInterface }
    }

    /// The pcap filter expression; empty when nothing is filtered.
    public func filterExpression() throws(Invalid) -> String {
        var clauses: [String] = []
        func add(_ field: Field, _ term: (String) throws(Invalid) -> String) throws(Invalid) {
            var terms: [String] = []
            for item in field.items { terms.append(try term(item)) }
            guard !terms.isEmpty else { return }
            clauses.append((field.negated ? "not " : "") + "(" + terms.joined(separator: " or ") + ")")
        }
        try add(transports) { value throws(Invalid) in
            guard Self.transportNames.contains(value.lowercased()) else { throw .transport(value) }
            return value.lowercased()
        }
        try add(networks) { value throws(Invalid) in
            guard Self.networkNames.contains(value.lowercased()) else { throw .networkProtocol(value) }
            return value.lowercased()
        }
        try add(hosts) { value throws(Invalid) in
            guard let cidr = CIDR(value), !value.contains("%") else { throw .host(value) }
            return cidr.prefixLength == cidr.network.bitWidth ? "host \(cidr.network.description)" : "net \(cidr.description)"
        }
        try add(macs) { value throws(Invalid) in
            let parts = value.lowercased().split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 6, parts.allSatisfy({ $0.count == 2 && $0.allSatisfy(\.isHexDigit) && $0.allSatisfy(\.isASCII) })
            else { throw .mac(value) }
            return "ether host \(parts.joined(separator: ":"))"
        }
        try add(ports) { value throws(Invalid) in
            let ends = value.split(separator: "-", omittingEmptySubsequences: false).map { UInt16($0) }
            if ends.count == 1, let port = ends[0], port > 0 { return "port \(port)" }
            if ends.count == 2, let low = ends[0], let high = ends[1], low > 0, low <= high { return "portrange \(low)-\(high)" }
            throw .port(value)
        }
        return clauses.joined(separator: " and ")
    }
}
