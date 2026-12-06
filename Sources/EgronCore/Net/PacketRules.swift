import Foundation

/// A signature in the subset of the Suricata and Snort rule language that can be judged one packet at a time:
/// header (protocol, addresses, ports, direction), `content` with its position modifiers, `dsize`, `itype`, `icode`.
///
/// A rule using anything that narrows a match and is not supported is skipped, never run with the part left out. The
/// one exception is `flow`, which needs connection state a saved capture is not tracked for: it is ignored and the rule
/// says so (`ignoresFlow`). Streams are not reassembled, so a pattern split between packets is not found.
public struct PacketRule: Sendable, Hashable {
    struct AddressSet: Sendable, Hashable {
        var included: [CIDR] = [], excluded: [CIDR] = []
        func contains(_ address: String) -> Bool {
            guard !included.isEmpty || !excluded.isEmpty else { return true }
            guard let ip = IPAddress(address) else { return false }
            if excluded.contains(where: { $0.contains(ip) }) { return false }
            return included.isEmpty || included.contains { $0.contains(ip) }
        }
    }

    struct PortSet: Sendable, Hashable {
        var included: [ClosedRange<UInt16>] = [], excluded: [ClosedRange<UInt16>] = []
        func contains(_ port: UInt16) -> Bool {
            if excluded.contains(where: { $0.contains(port) }) { return false }
            return included.isEmpty || included.contains { $0.contains(port) }
        }
    }

    struct Content: Sendable, Hashable {
        var bytes: [UInt8]
        var negated = false, nocase = false
        var offset: Int?, depth: Int?, distance: Int?, within: Int?
    }

    public var action: String
    var transport: String
    var source = AddressSet(), destination = AddressSet()
    var sourcePorts = PortSet(), destinationPorts = PortSet()
    var bothDirections = false
    var contents: [Content] = []
    var size: ClosedRange<Int>?
    var icmpType: UInt8?, icmpCode: UInt8?
    public var message = ""
    public var sid = 0
    public var priority = 3
    public var classtype = ""
    public var ignoresFlow = false

    public func matches(_ packet: CapturePacket) -> Bool {
        switch transport {
        case "ip": break
        case "icmp": guard packet.transport.hasPrefix("ICMP") else { return false }
        default: guard packet.transport.lowercased() == transport else { return false }
        }
        // Ports first: they are cheap and rule most packets out before any address is parsed.
        let forward = sourcePorts.contains(packet.srcPort) && destinationPorts.contains(packet.dstPort)
            && source.contains(packet.srcIP) && destination.contains(packet.dstIP)
        let backward = bothDirections && sourcePorts.contains(packet.dstPort) && destinationPorts.contains(packet.srcPort)
            && source.contains(packet.dstIP) && destination.contains(packet.srcIP)
        guard forward || backward else { return false }
        if let size, !size.contains(packet.payload.count) { return false }
        if let icmpType, packet.icmpType != icmpType { return false }
        if let icmpCode, packet.icmpCode != icmpCode { return false }
        guard !contents.isEmpty else { return true }
        let lowered = contents.contains(where: \.nocase) ? packet.payload.map(Self.lower) : []
        var budget = 4096
        return find(0, after: 0, in: packet.payload, lowered: lowered, budget: &budget)
    }

    /// Places content `index` and the ones after it, trying later positions when a following content does not fit.
    private func find(_ index: Int, after previousEnd: Int, in payload: [UInt8], lowered: [UInt8], budget: inout Int) -> Bool {
        guard index < contents.count else { return true }
        let c = contents[index]
        let data = c.nocase ? lowered : payload
        let needle = c.nocase ? c.bytes.map(Self.lower) : c.bytes
        let relative = c.distance != nil || c.within != nil
        let start = relative ? previousEnd + (c.distance ?? 0) : (c.offset ?? 0)
        var end = data.count
        if relative, let within = c.within { end = min(end, previousEnd + (c.distance ?? 0) + within) }
        if !relative, let depth = c.depth { end = min(end, (c.offset ?? 0) + depth) }
        var position = max(0, start)
        while position + needle.count <= end {
            if data[position ..< position + needle.count].elementsEqual(needle) {
                if c.negated { return false }
                if find(index + 1, after: position + needle.count, in: payload, lowered: lowered, budget: &budget) { return true }
                budget -= 1
                if budget <= 0 { return false }
            }
            position += 1
        }
        return c.negated && find(index + 1, after: previousEnd, in: payload, lowered: lowered, budget: &budget)
    }

    private static func lower(_ byte: UInt8) -> UInt8 { (65 ... 90).contains(byte) ? byte + 32 : byte }
}

/// The rules of one rules file, with the lines that could not be loaded and why.
public struct PacketRuleSet: Sendable {
    public struct Skipped: Sendable, Hashable {
        public var line: Int
        public var reason: String
    }

    public static let maximumRules = 20_000
    public static let maximumBytes = 8 * 1_048_576

    public private(set) var rules: [PacketRule] = []
    public private(set) var skipped: [Skipped] = []

    public init(text: String) {
        for (number, raw) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if rules.count >= Self.maximumRules {
                skipped.append(Skipped(line: number + 1, reason: "more than \(Self.maximumRules) rules"))
                break
            }
            do {
                rules.append(try Self.parse(line))
            } catch {
                skipped.append(Skipped(line: number + 1, reason: error.reason))
            }
        }
    }

    // MARK: - Parsing

    private struct Unsupported: Error {
        var reason: String
        init(_ reason: String) { self.reason = reason }
    }

    private static func parse(_ line: String) throws(Unsupported) -> PacketRule {
        guard let open = line.firstIndex(of: "("), line.hasSuffix(")") else { throw Unsupported("not a rule") }
        let header = tokens(String(line[..<open]))
        guard header.count == 7 else { throw Unsupported("header is not “action protocol source port direction destination port”") }
        guard ["alert", "drop", "reject", "pass"].contains(header[0]) else { throw Unsupported("unknown action \(header[0])") }
        guard ["tcp", "udp", "icmp", "ip"].contains(header[1]) else { throw Unsupported("protocol \(header[1]) is not supported") }
        guard header[4] == "->" || header[4] == "<>" else { throw Unsupported("unknown direction \(header[4])") }
        var rule = PacketRule(action: header[0], transport: header[1])
        rule.source = try addresses(header[2])
        rule.sourcePorts = try ports(header[3])
        rule.bothDirections = header[4] == "<>"
        rule.destination = try addresses(header[5])
        rule.destinationPorts = try ports(header[6])
        for (name, value) in try options(String(line[line.index(after: open) ..< line.index(before: line.endIndex)])) {
            try apply(name, value, to: &rule)
        }
        return rule
    }

    /// Splits the header on spaces, keeping `[a, b]` lists together.
    private static func tokens(_ header: String) -> [String] {
        var out: [String] = [], current = "", depth = 0
        for ch in header {
            if ch == "[" { depth += 1 }
            if ch == "]" { depth -= 1 }
            if ch == " " || ch == "\t" {
                if depth == 0, !current.isEmpty { out.append(current); current = "" }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty { out.append(current) }
        return out
    }

    private static let homeNetwork = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"]
        .compactMap(CIDR.init)

    private static func items(_ text: String) throws(Unsupported) -> [(value: String, negated: Bool)] {
        var body = text
        var allNegated = false
        if body.hasPrefix("!") { allNegated = true; body.removeFirst() }
        if body.hasPrefix("["), body.hasSuffix("]") { body = String(body.dropFirst().dropLast()) }
        guard !body.contains("[") else { throw Unsupported("nested lists are not supported") }
        return body.split(separator: ",").map { part in
            let item = part.trimmingCharacters(in: .whitespaces)
            return item.hasPrefix("!") ? (String(item.dropFirst()), !allNegated) : (item, allNegated)
        }
    }

    private static func addresses(_ text: String) throws(Unsupported) -> PacketRule.AddressSet {
        var set = PacketRule.AddressSet()
        for (value, negated) in try items(text) {
            let networks: [CIDR]
            var isNegated = negated
            switch value {
            case "any": continue
            case "$HOME_NET": networks = homeNetwork
            case "$EXTERNAL_NET": networks = homeNetwork; isNegated.toggle()
            default:
                guard let cidr = CIDR(value) else { throw Unsupported("address \(value) is not supported") }
                networks = [cidr]
            }
            if isNegated { set.excluded += networks } else { set.included += networks }
        }
        return set
    }

    private static func ports(_ text: String) throws(Unsupported) -> PacketRule.PortSet {
        var set = PacketRule.PortSet()
        for (value, negated) in try items(text) where value != "any" {
            let ends = value.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            let low: UInt16?, high: UInt16?
            if ends.count == 1 {
                low = UInt16(ends[0]); high = low
            } else if ends.count == 2 {
                low = ends[0].isEmpty ? 0 : UInt16(ends[0]); high = ends[1].isEmpty ? .max : UInt16(ends[1])
            } else {
                low = nil; high = nil
            }
            guard let low, let high, low <= high else { throw Unsupported("port \(value) is not supported") }
            if negated { set.excluded.append(low ... high) } else { set.included.append(low ... high) }
        }
        return set
    }

    /// `name:value;` pairs; semicolons inside quotes or escaped do not end an option.
    private static func options(_ body: String) throws(Unsupported) -> [(String, String)] {
        var out: [(String, String)] = [], current = "", quoted = false, escaped = false
        for ch in body {
            if escaped { current.append(ch); escaped = false; continue }
            switch ch {
            case "\\": escaped = true; current.append(ch)
            case "\"": quoted.toggle(); current.append(ch)
            case ";" where !quoted:
                let parts = current.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                let name = parts[0].trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { out.append((name, parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespaces) : "")) }
                current = ""
            default: current.append(ch)
            }
        }
        guard !quoted, current.trimmingCharacters(in: .whitespaces).isEmpty else { throw Unsupported("an option is not closed") }
        return out
    }

    private static func unquoted(_ value: String) -> String {
        var text = value
        if text.hasPrefix("\""), text.hasSuffix("\""), text.count >= 2 { text = String(text.dropFirst().dropLast()) }
        var out = "", escaped = false
        for ch in text {
            if !escaped, ch == "\\" { escaped = true; continue }
            out.append(ch); escaped = false
        }
        return out
    }

    private static func bytes(_ value: String) throws(Unsupported) -> [UInt8] {
        guard value.hasPrefix("\""), value.hasSuffix("\""), value.count >= 2 else { throw Unsupported("content is not quoted") }
        var out: [UInt8] = [], hex = false, digits = "", escaped = false
        for ch in value.dropFirst().dropLast() {
            if escaped { out += [UInt8](String(ch).utf8); escaped = false; continue }
            if ch == "|" {
                guard digits.isEmpty else { throw Unsupported("content has odd hex") }
                hex.toggle()
            } else if hex {
                if ch == " " { continue }
                guard ch.isHexDigit, ch.isASCII else { throw Unsupported("content has bad hex") }
                digits.append(ch)
                if digits.count == 2, let byte = UInt8(digits, radix: 16) { out.append(byte); digits = "" }
            } else if ch == "\\" {
                escaped = true
            } else {
                out += [UInt8](String(ch).utf8)
            }
        }
        guard !hex, !out.isEmpty else { throw Unsupported("content is empty or unfinished") }
        return out
    }

    private static func apply(_ name: String, _ value: String, to rule: inout PacketRule) throws(Unsupported) {
        func number() throws(Unsupported) -> Int {
            guard let n = Int(value) else { throw Unsupported("\(name) needs a number") }
            return n
        }
        func position(_ set: (inout PacketRule.Content, Int) -> Void) throws(Unsupported) {
            guard !rule.contents.isEmpty else { throw Unsupported("\(name) comes before any content") }
            set(&rule.contents[rule.contents.count - 1], try number())
        }
        switch name {
        case "msg": rule.message = unquoted(value)
        case "sid": rule.sid = try number()
        case "priority": rule.priority = try number()
        case "classtype": rule.classtype = value
        case "rev", "gid", "reference", "metadata", "target", "fast_pattern": break
        case "flow": rule.ignoresFlow = true
        case "content":
            let negated = value.hasPrefix("!")
            rule.contents.append(.init(bytes: try bytes(negated ? String(value.dropFirst()) : value), negated: negated))
        case "nocase":
            guard !rule.contents.isEmpty else { throw Unsupported("nocase comes before any content") }
            rule.contents[rule.contents.count - 1].nocase = true
        case "offset": try position { $0.offset = $1 }
        case "depth": try position { $0.depth = $1 }
        case "distance": try position { $0.distance = $1 }
        case "within": try position { $0.within = $1 }
        case "dsize":
            let ends = value.components(separatedBy: "<>")
            if ends.count == 2, let low = Int(ends[0]), let high = Int(ends[1]), low < high - 1 {
                rule.size = (low + 1) ... (high - 1)
            } else if value.hasPrefix(">"), let n = Int(value.dropFirst()), n >= 0, n < Int.max {
                rule.size = (n + 1) ... Int.max
            } else if value.hasPrefix("<"), let n = Int(value.dropFirst()), n > 0 {
                rule.size = 0 ... (n - 1)
            } else if let n = Int(value), n >= 0 {
                rule.size = n ... n
            } else {
                throw Unsupported("dsize \(value) is not supported")
            }
        case "itype":
            guard let n = UInt8(value) else { throw Unsupported("itype \(value) is not supported") }
            rule.icmpType = n
        case "icode":
            guard let n = UInt8(value) else { throw Unsupported("icode \(value) is not supported") }
            rule.icmpCode = n
        default: throw Unsupported("option \(name) is not supported")
        }
    }

    // MARK: - Matching

    /// One rule seen between two endpoints.
    public struct Match: Sendable, Hashable, Identifiable {
        public var sid: Int
        public var message: String
        public var action: String
        public var priority: Int
        public var source: String
        public var destination: String
        public var packets: Int
        public var id: String { "\(sid)|\(message)|\(source)|\(destination)" }

        public var line: String {
            "\(message) (sid \(sid), priority \(priority), \(action)): \(source) → \(destination), \(packets) \(packets == 1 ? "packet" : "packets")"
        }
    }

    public struct Scanner: Sendable {
        public static let maximumMatches = 500
        let rules: [PacketRule]
        private var order: [String] = []
        private var byID: [String: Match] = [:]

        init(rules: [PacketRule]) { self.rules = rules }

        /// Most urgent first (priority 1 is the highest), then the order first seen.
        public var matches: [Match] {
            order.compactMap { byID[$0] }.enumerated()
                .sorted { ($0.element.priority, $0.offset) < ($1.element.priority, $1.offset) }
                .map(\.element)
        }

        public mutating func consume(_ packet: CapturePacket) {
            for rule in rules where rule.matches(packet) {
                // A pass rule lets the packet go before any later rule is asked.
                if rule.action == "pass" { return }
                var match = Match(sid: rule.sid, message: rule.message, action: rule.action, priority: rule.priority,
                                  source: packet.srcIP, destination: "\(packet.dstIP):\(packet.dstPort)", packets: 1)
                if byID[match.id] != nil {
                    byID[match.id]?.packets += 1
                } else if order.count < Self.maximumMatches {
                    order.append(match.id)
                    match.packets = 1
                    byID[match.id] = match
                }
            }
        }
    }

    /// Pass rules are asked first, as Suricata does.
    public func scanner() -> Scanner {
        Scanner(rules: rules.filter { $0.action == "pass" } + rules.filter { $0.action != "pass" })
    }

    public func matches(in capture: Data) -> [Match] {
        var scan = scanner()
        _ = PcapSignals.packets(capture) { scan.consume($0) }
        return scan.matches
    }
}
