import Foundation

// DNS firewall core: DNS answered on Egron's own path.
//
// This is the part that can be written, tested and reasoned about without a socket: the DNS wire codec and the
// policy that decides what happens to a query. The transport — a resolver bound to 127.0.0.1:53 with
// admin-gated `networksetup` DNS, or a NetworkExtension DNS proxy — reads a datagram, calls
// `DNSPacket.parse` + `DNSFirewallPolicy.evaluate`, and either answers with `DNSResponseBuilder` or relays the
// bytes to a `DNSUpstream`. Nothing here touches the network, the keychain or a UI.
//
// The block/forward/NXDOMAIN shape and the suffix-matching rule follow Wiretap
// `backend/detection/dnsfw.py` (`parse_qname`, `build_nxdomain`, `DomainFilter`) — Wiretap project,
// AGPL-3.0-or-later, the same license family as Egron. The codec itself is rewritten here because Wiretap only
// parses a query's QNAME without compression pointers, and a filtering resolver has to parse whole messages.

// MARK: - Limits and errors

/// Protocol limits and byte helpers for the DNS codec.
///
/// The 64 KiB message cap is the largest DNS message the format allows over TCP; UDP answers we build are a few
/// hundred bytes. Everything else is RFC 1035 §2.3.4 (255 octets per name, 63 per label).
public enum DNSWire {
    public static let maxMessageBytes = 64 * 1024
    public static let headerBytes = 12
    public static let maxNameBytes = 255
    public static let maxLabelBytes = 63
    public static let maxNameLabels = 127
    /// Second guard against pointer chains. The "point strictly backwards" rule already makes a loop impossible;
    /// this bounds the work even if a packet somehow gets past it.
    public static let maxPointerJumps = 16

    static func u16(_ bytes: [UInt8], _ at: Int) -> UInt16 { UInt16(bytes[at]) << 8 | UInt16(bytes[at + 1]) }

    static func u32(_ bytes: [UInt8], _ at: Int) -> UInt32 {
        UInt32(bytes[at]) << 24 | UInt32(bytes[at + 1]) << 16 | UInt32(bytes[at + 2]) << 8 | UInt32(bytes[at + 3])
    }

    static func put16(_ value: UInt16, into out: inout [UInt8]) {
        out.append(UInt8(truncatingIfNeeded: value >> 8)); out.append(UInt8(truncatingIfNeeded: value))
    }

    static func put32(_ value: UInt32, into out: inout [UInt8]) {
        out.append(UInt8(truncatingIfNeeded: value >> 24)); out.append(UInt8(truncatingIfNeeded: value >> 16))
        out.append(UInt8(truncatingIfNeeded: value >> 8)); out.append(UInt8(truncatingIfNeeded: value))
    }

    /// Largest name in text form: 255 wire bytes minus the length octet of the final (zero-length) label and the
    /// one the name itself needs.
    public static let maxNameTextBytes = 253

    /// Checks a name we are about to write to the wire, and every name we parsed: labels that fit, no empty
    /// labels, whole name short enough. Parsing runs this on the normalized form, which is what guarantees that
    /// anything `parse` accepted, `bytes()` can write back out.
    static func validate(name: String) throws {
        guard name.utf8.count <= maxNameTextBytes else { throw DNSPacketError.nameTooLong(seen: name.utf8.count) }
        guard !name.isEmpty else { return }   // the root name writes as a single 0 length byte
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count <= maxNameLabels else { throw DNSPacketError.tooManyLabels(seen: labels.count) }
        var wireBytes = 1
        for label in labels {
            let size = label.utf8.count
            guard size > 0 else { throw DNSPacketError.emptyLabel }
            guard size <= maxLabelBytes else { throw DNSPacketError.labelTooLong(seen: size) }
            wireBytes += size + 1
        }
        guard wireBytes <= maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
    }
}

/// Why a DNS message was refused. Malformed input is rejected rather than guessed at: a firewall that answers a
/// half-parsed query can answer the wrong question.
public enum DNSPacketError: Error, Sendable, Hashable, CustomStringConvertible {
    /// Fewer bytes than the 12-byte header.
    case tooShort(seen: Int)
    /// Larger than `DNSWire.maxMessageBytes`.
    case oversized(seen: Int)
    /// The message ends before the field it declares.
    case truncated(at: Int, needs: Int)
    /// A label length octet with the top two bits `01` or `11` — reserved by RFC 1035, never seen in the wild.
    case reservedLabelOctet(UInt8)
    case labelTooLong(seen: Int)
    /// A compression pointer that does not point strictly backwards inside the message, or a chain too long.
    /// Both are the shape of the classic pointer-loop crasher.
    case pointerLoop(at: Int, target: Int)
    case nameTooLong(seen: Int)
    case tooManyLabels(seen: Int)
    /// A label containing a literal `.`. Legal-ish bytes, but they would forge a label boundary and let a packet
    /// dress one name as another for suffix matching, so the codec refuses them.
    case embeddedDot
    /// A query with an empty question section.
    case noQuestion
    case emptyLabel
    /// Bytes left over after the sections the header counted for.
    case trailingBytes(seen: Int)
    /// An RDATA blob too long to write back out (the rdlength field is 16 bits).
    case recordTooLarge(seen: Int)

    public var description: String {
        switch self {
        case .tooShort(let seen): "DNS message is only \(seen) bytes, less than a header"
        case .oversized(let seen): "DNS message claims \(seen) bytes, over the \(DNSWire.maxMessageBytes) byte cap"
        case .truncated(let at, let needs): "DNS message ends at offset \(at), which needs \(needs) more bytes"
        case .reservedLabelOctet(let byte): "DNS name uses reserved label octet 0x\(String(byte, radix: 16))"
        case .labelTooLong(let seen): "DNS label is \(seen) bytes, over \(DNSWire.maxLabelBytes)"
        case .pointerLoop(let at, let target): "DNS name pointer at \(at) points to \(target), which is not behind it"
        case .nameTooLong(let seen): "DNS name is \(seen) bytes, over \(DNSWire.maxNameBytes)"
        case .tooManyLabels(let seen): "DNS name has \(seen) labels, over \(DNSWire.maxNameLabels)"
        case .embeddedDot: "DNS label contains a literal dot"
        case .noQuestion: "DNS query has no question"
        case .emptyLabel: "DNS name has an empty label"
        case .trailingBytes(let seen): "\(seen) bytes of DNS message left after the counted sections"
        case .recordTooLarge(let seen): "DNS record data is \(seen) bytes, over the 65535 byte field"
        }
    }
}

// MARK: - Message model

/// What was asked for: one entry of the question section.
///
/// `name` is always normalized (`DomainName.normalize`): lowercase, no trailing dot. Every comparison the
/// firewall makes (blocklist, hosts override, later rule matching) uses it.
///
/// `wireName` is the name as the query spelled it, original case kept. Replies echo it, because a client that
/// randomizes the case of its query names (DNS 0x20) drops a reply whose question differs from what it sent.
public struct DNSQuestion: Sendable, Hashable {
    public var name: String
    public internal(set) var wireName: String
    public var type: DNSRecordType
    public var classCode: DNSClass

    public init(name: String, type: DNSRecordType, classCode: DNSClass = .internet) {
        self.name = name; self.wireName = name; self.type = type; self.classCode = classCode
    }

    /// The spelling to write: the wire form when it still names the same thing as `name`, else `name`.
    var nameToWrite: String { DomainName.normalize(wireName) == name ? wireName : name }
}

/// A record type. Only A and AAAA are modelled; everything else keeps its number, because the firewall still has
/// to answer a query for it without understanding it.
public enum DNSRecordType: Sendable, Hashable, CustomStringConvertible {
    case a, aaaa, other(UInt16)

    public init(rawValue: UInt16) {
        switch rawValue {
        case 1: self = .a
        case 28: self = .aaaa
        default: self = .other(rawValue)
        }
    }

    public var rawValue: UInt16 {
        switch self {
        case .a: 1
        case .aaaa: 28
        case .other(let value): value
        }
    }

    public var description: String {
        switch self {
        case .a: "A"
        case .aaaa: "AAAA"
        case .other(let value): "TYPE\(value)"
        }
    }
}

extension DNSRecordType {
    /// The types DNS protection can refuse by name. A is left out: refusing it would stop name resolution altogether.
    public static let blockable: [(name: String, code: UInt16)] = [
        ("AAAA", 28), ("ANY", 255), ("HINFO", 13), ("HTTPS", 65), ("MX", 15), ("NULL", 10),
        ("PTR", 12), ("SRV", 33), ("SVCB", 64), ("TXT", 16),
    ]
}

public enum DNSClass: Sendable, Hashable {
    case internet, other(UInt16)

    public init(rawValue: UInt16) { self = rawValue == 1 ? .internet : .other(rawValue) }
    public var rawValue: UInt16 {
        switch self {
        case .internet: 1
        case .other(let value): value
        }
    }
}

/// One resource record from the answer section.
///
/// RDATA is kept verbatim. Names inside RDATA (CNAME, NS, PTR) may therefore still hold compression pointers we
/// do not expand — those records are opaque to the firewall, which is why only A/AAAA expose an address.
public struct DNSResourceRecord: Sendable, Hashable {
    public var name: String
    public var type: DNSRecordType
    public var classCode: DNSClass
    public var ttl: UInt32
    public var data: [UInt8]

    public init(name: String, type: DNSRecordType, classCode: DNSClass = .internet, ttl: UInt32, data: [UInt8]) {
        self.name = name; self.type = type; self.classCode = classCode; self.ttl = ttl; self.data = data
    }

    /// The address of an A or AAAA record, `nil` for any other type or an A/AAAA whose RDATA has the wrong length.
    public var address: IPAddress? {
        switch (type, data.count) {
        case (.a, 4):
            return IPAddress(data.map(String.init).joined(separator: "."))
        case (.aaaa, 16):
            let groups = stride(from: 0, to: 16, by: 2).map { String(UInt16(data[$0]) << 8 | UInt16(data[$0 + 1]), radix: 16) }
            return IPAddress(groups.joined(separator: ":"))
        default:
            return nil
        }
    }
}

/// The RCODE field of the flags word.
public enum DNSResponseCode: UInt8, Sendable, Hashable {
    case noError = 0, formatError = 1, serverFailure = 2, notExistent = 3, notImplemented = 4, refused = 5
}

/// A parsed DNS message: header, question section, and the answer records.
///
/// Authority and additional sections are not modelled — a filtering resolver never needs them, and an upstream
/// response is relayed as the bytes that arrived, not re-serialized. They are skipped when counting, and their
/// presence is what makes `trailingBytes` acceptable.
///
/// `bytes()` is canonical, not identical to the input: names are written uncompressed and unmodelled sections are
/// dropped. Round-trip is exact for messages this type built itself, which is what the response path relies on.
public struct DNSPacket: Sendable, Hashable {
    public var id: UInt16
    /// The raw 16-bit flags word. Use the accessors below rather than bit tests at the call sites.
    public var flags: UInt16
    public private(set) var questions: [DNSQuestion]
    public private(set) var records: [DNSResourceRecord]

    private init(uncheckedID id: UInt16, uncheckedFlags flags: UInt16, questions: [DNSQuestion], records: [DNSResourceRecord]) {
        self.id = id; self.flags = flags; self.questions = questions; self.records = records
    }

    /// Builds a message we can guarantee serializes. Throws for names or records that cannot be written.
    public init(id: UInt16, flags: UInt16, questions: [DNSQuestion], records: [DNSResourceRecord] = []) throws {
        for question in questions {
            try DNSWire.validate(name: question.name)
            try DNSWire.validate(name: question.nameToWrite)
        }
        for record in records {
            try DNSWire.validate(name: record.name)
            guard record.data.count <= 0xffff else { throw DNSPacketError.recordTooLarge(seen: record.data.count) }
        }
        let built = DNSPacket(uncheckedID: id, uncheckedFlags: flags, questions: questions, records: records)
        let size = built.bytes().count
        guard size <= DNSWire.maxMessageBytes else { throw DNSPacketError.oversized(seen: size) }
        self = built
    }

    // MARK: flags

    public var isResponse: Bool { flags & 0x8000 != 0 }
    public var isQuery: Bool { !isResponse }
    public var opcode: UInt8 { UInt8((flags & 0x7800) >> 11) }
    public var isTruncated: Bool { flags & 0x0200 != 0 }
    public var recursionDesired: Bool { flags & 0x0100 != 0 }
    public var recursionAvailable: Bool { flags & 0x0080 != 0 }
    /// `nil` for the RCODE values this codec does not name (6…15).
    public var responseCode: DNSResponseCode? { DNSResponseCode(rawValue: UInt8(flags & 0x000f)) }
    public var question: DNSQuestion? { questions.first }

    // MARK: parsing

    public static func parse(_ data: Data) throws -> DNSPacket { try parse([UInt8](data)) }

    public static func parse(_ bytes: [UInt8]) throws -> DNSPacket {
        guard bytes.count <= DNSWire.maxMessageBytes else { throw DNSPacketError.oversized(seen: bytes.count) }
        guard bytes.count >= DNSWire.headerBytes else { throw DNSPacketError.tooShort(seen: bytes.count) }
        let id = DNSWire.u16(bytes, 0), flags = DNSWire.u16(bytes, 2)
        let questionCount = Int(DNSWire.u16(bytes, 4)), answerCount = Int(DNSWire.u16(bytes, 6))
        let unmodelledCount = Int(DNSWire.u16(bytes, 8)) + Int(DNSWire.u16(bytes, 10))
        // A query with no question is malformed; a response may legitimately have none.
        guard questionCount > 0 || flags & 0x8000 != 0 else { throw DNSPacketError.noQuestion }

        var offset = DNSWire.headerBytes
        var questions: [DNSQuestion] = []
        // The counts are bounded by the message size (a question is at least 5 bytes), so a bogus 65535 here
        // stops on the first `truncated` rather than looping.
        for _ in 0..<questionCount {
            let (name, wireName) = try readNameKeepingCase(bytes, &offset)
            guard offset + 4 <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: 4) }
            let type = DNSRecordType(rawValue: DNSWire.u16(bytes, offset))
            let classCode = DNSClass(rawValue: DNSWire.u16(bytes, offset + 2))
            offset += 4
            var question = DNSQuestion(name: name, type: type, classCode: classCode)
            question.wireName = wireName
            questions.append(question)
        }

        var records: [DNSResourceRecord] = []
        for _ in 0..<answerCount {
            let name = try readName(bytes, &offset)
            guard offset + 10 <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: 10) }
            let type = DNSRecordType(rawValue: DNSWire.u16(bytes, offset))
            let classCode = DNSClass(rawValue: DNSWire.u16(bytes, offset + 2))
            let ttl = DNSWire.u32(bytes, offset + 4)
            let dataLength = Int(DNSWire.u16(bytes, offset + 8))
            offset += 10
            guard offset + dataLength <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: dataLength) }
            records.append(DNSResourceRecord(name: name, type: type, classCode: classCode, ttl: ttl,
                                             data: Array(bytes[offset..<offset + dataLength])))
            offset += dataLength
        }

        // Leftover bytes are only legitimate when the header counted records we do not model (SOA, OPT/EDNS…).
        guard unmodelledCount > 0 || offset == bytes.count else { throw DNSPacketError.trailingBytes(seen: bytes.count - offset) }
        return DNSPacket(uncheckedID: id, uncheckedFlags: flags, questions: questions, records: records)
    }

    /// Reads a name, following compression pointers, and leaves `offset` after the name as the caller wrote it.
    private static func readName(_ bytes: [UInt8], _ offset: inout Int) throws -> String {
        try readNameKeepingCase(bytes, &offset).name
    }

    /// `readName`, also returning the labels as they were written (original case). The wire form falls back to
    /// the normalized name when it cannot be written back out unchanged (lossy UTF-8 decoding can lengthen it).
    private static func readNameKeepingCase(_ bytes: [UInt8], _ offset: inout Int) throws -> (name: String, wireName: String) {
        var labels: [String] = []
        var position = offset
        var resume: Int?          // where the next field starts: just past the first pointer, not past the chain
        var wireBytes = 0, jumps = 0
        while true {
            guard position < bytes.count else { throw DNSPacketError.truncated(at: position, needs: 1) }
            let length = Int(bytes[position])
            if length == 0 { position += 1; wireBytes += 1; break }
            if length & 0xc0 == 0xc0 {
                guard position + 1 < bytes.count else { throw DNSPacketError.truncated(at: position, needs: 2) }
                let target = (length & 0x3f) << 8 | Int(bytes[position + 1])
                // A pointer must land on an earlier name inside this message. That rules out self-pointers,
                // forward pointers and pointers into the header — every shape a pointer loop takes.
                guard target >= DNSWire.headerBytes, target < position else { throw DNSPacketError.pointerLoop(at: position, target: target) }
                jumps += 1
                guard jumps <= DNSWire.maxPointerJumps else { throw DNSPacketError.pointerLoop(at: position, target: target) }
                if resume == nil { resume = position + 2 }
                wireBytes += 2
                guard wireBytes <= DNSWire.maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
                position = target
                continue
            }
            guard length & 0xc0 == 0 else { throw DNSPacketError.reservedLabelOctet(bytes[position]) }
            guard length <= DNSWire.maxLabelBytes else { throw DNSPacketError.labelTooLong(seen: length) }
            guard position + 1 + length <= bytes.count else { throw DNSPacketError.truncated(at: position, needs: 1 + length) }
            let label = bytes[(position + 1)..<(position + 1 + length)]
            guard !label.contains(0x2e) else { throw DNSPacketError.embeddedDot }
            labels.append(String(decoding: label, as: UTF8.self))
            guard labels.count <= DNSWire.maxNameLabels else { throw DNSPacketError.tooManyLabels(seen: labels.count) }
            wireBytes += 1 + length
            guard wireBytes <= DNSWire.maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
            position += 1 + length
        }
        offset = resume ?? position
        // Labels are decoded as UTF-8 rather than assumed ASCII: mDNS and local names carry non-ASCII bytes. The
        // cost is honest — a non-ASCII label never matches an ASCII blocklist entry, so such a name forwards.
        // Lossy decoding can only lengthen a name (invalid bytes become replacement characters) and Unicode
        // lowercasing can too ("İ" becomes "i" plus a combining dot), so the normalized form is re-checked
        // against the wire limits here. That keeps the invariant `bytes()` relies on: anything we parsed, we can
        // write back out.
        let raw = labels.joined(separator: ".")
        let name = DomainName.normalize(raw)
        try DNSWire.validate(name: name)
        let wireName = (try? DNSWire.validate(name: raw)) != nil ? raw : name
        return (name, wireName)
    }

    // MARK: serializing

    /// The message on the wire, with names written uncompressed.
    public func bytes() -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(questions.count * 24 + records.count * 40 + DNSWire.headerBytes)
        DNSWire.put16(id, into: &out); DNSWire.put16(flags, into: &out)
        DNSWire.put16(UInt16(truncatingIfNeeded: questions.count), into: &out)
        DNSWire.put16(UInt16(truncatingIfNeeded: records.count), into: &out)
        DNSWire.put16(0, into: &out); DNSWire.put16(0, into: &out)   // we never write authority / additional
        for question in questions {
            writeName(question.nameToWrite, into: &out)
            DNSWire.put16(question.type.rawValue, into: &out); DNSWire.put16(question.classCode.rawValue, into: &out)
        }
        for record in records {
            writeName(record.name, into: &out)
            DNSWire.put16(record.type.rawValue, into: &out); DNSWire.put16(record.classCode.rawValue, into: &out)
            DNSWire.put32(record.ttl, into: &out)
            DNSWire.put16(UInt16(truncatingIfNeeded: record.data.count), into: &out)
            out.append(contentsOf: record.data)
        }
        return out
    }

    private func writeName(_ name: String, into out: inout [UInt8]) {
        guard !name.isEmpty else { out.append(0); return }
        for label in name.split(separator: ".", omittingEmptySubsequences: false) {
            let raw = [UInt8](label.utf8)
            // `init` already checked every name; a violation here means an invariant broke, not bad input.
            precondition(raw.count > 0 && raw.count <= DNSWire.maxLabelBytes, "unvalidated DNS name \(name)")
            out.append(UInt8(raw.count)); out.append(contentsOf: raw)
        }
        out.append(0)
    }
}

// MARK: - Building the answers a firewall sends

/// Responses that echo a query's id and question section, with the question written uncompressed.
///
/// EDNS OPT records in the query are not echoed: our answers are small enough for the 512-byte UDP limit anyway,
/// and a client that insists on OPT in the reply retries over TCP rather than failing. Wiretap's `build_nxdomain`
/// copies the question bytes verbatim instead; rewriting is safer here because the incoming name may be compressed.
public enum DNSResponseBuilder {
    /// Fixed TTL for synthesized answers. Short on purpose: a sinkhole or hosts entry that changes should stop
    /// being cached by the client within a minute.
    public static let defaultTTL: UInt32 = 60

    public static func nxdomain(to query: DNSPacket) throws -> DNSPacket { try echo(query, code: .notExistent, records: []) }

    public static func refused(to query: DNSPacket) throws -> DNSPacket { try echo(query, code: .refused, records: []) }

    /// NOERROR with no answers: the name exists but we are not giving an answer for this type.
    public static func noData(to query: DNSPacket) throws -> DNSPacket { try echo(query, code: .noError, records: []) }

    /// Answers with one A/AAAA record per address, in the given order.
    ///
    /// The primitive: it does not check the family against what the question asked for. Callers deciding from a
    /// policy go through `response(for:to:)`, which filters first.
    public static func answer(to query: DNSPacket, addresses: [IPAddress], ttl: UInt32 = defaultTTL) throws -> DNSPacket {
        let records = addresses.map { address in
            DNSResourceRecord(name: query.question?.nameToWrite ?? "",
                              type: address.isIPv4 ? .a : .aaaa,
                              ttl: ttl, data: address.bytes)
        }
        return try echo(query, code: .noError, records: records)
    }

    /// The reply a firewall should send for `decision`, or `nil` when the decision is `.forward` (relay it).
    ///
    /// Sinkhole and hosts addresses are filtered to the family the query asked for. Serving an A record for an
    /// AAAA query is not a valid answer — the client discards it — so a mismatch becomes a NODATA reply instead,
    /// which is what a filtering resolver is expected to do when it declines one type.
    public static func response(for decision: DNSFirewallDecision, to query: DNSPacket) throws -> DNSPacket? {
        switch decision {
        case .forward:
            return nil
        case .blocked(_, let action):
            switch action {
            case .nxdomain: return try nxdomain(to: query)
            case .noData: return try noData(to: query)
            case .sinkhole(let addresses):
                let asked = matchingFamily(addresses, for: query.question?.type)
                return asked.isEmpty ? try noData(to: query) : try answer(to: query, addresses: asked)
            }
        case .overridden(let addresses):
            let asked = matchingFamily(addresses, for: query.question?.type)
            return asked.isEmpty ? try noData(to: query) : try answer(to: query, addresses: asked)
        }
    }

    private static func matchingFamily(_ list: [IPAddress], for type: DNSRecordType?) -> [IPAddress] {
        switch type {
        case .a: list.filter(\.isIPv4)
        case .aaaa: list.filter(\.isIPv6)
        // Unknown type, or no question to ask a family for: no address of ours can be the right shape.
        case .other, nil: []
        }
    }

    /// Copies id, opcode and the RD bit, sets QR (and RA when RD was asked for, as a recursive resolver should),
    /// replaces RCODE, and re-writes the question section uncompressed.
    private static func echo(_ query: DNSPacket, code: DNSResponseCode, records: [DNSResourceRecord]) throws -> DNSPacket {
        var flags = query.flags & 0x7800        // keep the opcode
        flags |= 0x8000                          // QR
        if query.recursionDesired { flags |= 0x0100 | 0x0080 }   // RD echoed, RA set
        flags |= UInt16(code.rawValue)
        return try DNSPacket(id: query.id, flags: flags, questions: query.questions, records: records)
    }
}

// MARK: - Policy

/// What to do with a name the blocklist matched.
public enum DNSBlockAction: Sendable, Hashable {
    /// Answer "this name does not exist". The client stops without ever opening a connection.
    case nxdomain
    /// Answer with these addresses instead — a LAN sinkhole serving a block page. An empty list is treated as
    /// `.nxdomain` by `DNSFirewallPolicy`.
    case sinkhole([IPAddress])
    /// Answer that the name has no record of the asked type; what a refused record type gets.
    case noData
}

/// What the policy decided about one query.
public enum DNSFirewallDecision: Sendable, Hashable {
    /// Refuse the name. `matched` is the blocklist suffix that fired, for the log and the alert card.
    case blocked(matched: String, action: DNSBlockAction)
    /// Serve these addresses without asking anyone: a hosts-file entry for this exact name.
    case overridden([IPAddress])
    /// Nothing matched — relay to an upstream resolver.
    case forward
}

/// The DNS firewall's decision table: blocklist suffixes, what to do with them, and per-profile hosts overrides.
///
/// Precedence is override → block → forward. A hosts entry is something the user typed for this Mac, so it wins
/// over a list entry; Wiretap's proxy puts its whitelist above every list for the same reason.
///
/// Matching is on normalized forms (`DomainName.normalize`: lowercase, trailing dot stripped). It is deliberately
/// not internationalized: an entry for `bücher.example` and a query for its punycode form
/// (`xn--bcher-kva.example`) are two different strings here and will not match. Unicode names are rare in
/// blocklists; the failure mode is a name that forwards instead of blocking, never the other way round.
public struct DNSFirewallPolicy: Sendable {
    /// Memory guard for the blocklist subset. Lists in the wild reach a few hundred thousand domains; going
    /// beyond the cap drops additions rather than growing without bound.
    public static let maxBlockedSuffixes = 200_000
    /// Cap for one profile's hosts table. These are hand-written entries, not imported lists.
    public static let maxOverridesPerProfile = 4_096

    /// Normalized suffixes. `example.com` here matches `example.com` and any `*.example.com` — the same boundary
    /// rule as the address blocklist in `Models/Blocklist.swift`, so a domain behaves the same in both places.
    public private(set) var blockedSuffixes: Set<String>
    /// Settable, but an empty `.sinkhole([])` answers nothing at all: the initializer normalizes that to
    /// `.nxdomain`, and setting it later produces NODATA replies instead.
    public var blockAction: DNSBlockAction
    /// profile → exact normalized name → addresses. There is no implicit shared table: an override written for
    /// one profile must not leak into another.
    public private(set) var overridesByProfile: [String: [String: [IPAddress]]]
    /// Record types refused for every name that has no override.
    public private(set) var blockedTypes: Set<UInt16>

    public init(blockedSuffixes: [String] = [], blockAction: DNSBlockAction = .nxdomain,
                overridesByProfile: [String: [String: [IPAddress]]] = [:], blockedTypes: Set<UInt16> = []) {
        self.blockedTypes = blockedTypes
        var suffixes = Set<String>()
        for suffix in blockedSuffixes where Self.isValidBlocked(suffix) { suffixes.insert(DomainName.normalize(suffix)) }
        var table: [String: [String: [IPAddress]]] = [:]
        for (profile, entries) in overridesByProfile {
            var kept: [String: [IPAddress]] = [:]
            for (name, addresses) in entries where DomainName.isValid(name) && !addresses.isEmpty {
                kept[DomainName.normalize(name)] = addresses
            }
            if !kept.isEmpty { table[profile] = kept }
        }
        self.blockedSuffixes = suffixes
        // `.sinkhole([])` would answer nothing at all; fall back to the only safe interpretation.
        if case .sinkhole(let addresses) = blockAction, addresses.isEmpty { self.blockAction = .nxdomain }
        else { self.blockAction = blockAction }
        self.overridesByProfile = table
    }

    private static func isValidBlocked(_ domain: String) -> Bool {
        let d = DomainName.normalize(domain)
        // Same shape the address blocklist requires: a real, dotted domain. Single-label entries are refused so a
        // bare word in a list cannot swallow every mDNS or search-domain lookup for it.
        return d.contains(".") && DomainName.isValid(d)
    }

    /// Adds a blocked suffix. Returns false if the entry was invalid or the table is full.
    @discardableResult
    public mutating func block(_ domain: String) -> Bool {
        guard Self.isValidBlocked(domain) else { return false }
        guard blockedSuffixes.count < Self.maxBlockedSuffixes else { return false }
        blockedSuffixes.insert(DomainName.normalize(domain))
        return true
    }

    public mutating func unblock(_ domain: String) { blockedSuffixes.remove(DomainName.normalize(domain)) }

    /// Sets a hosts-style override for one profile. An empty address list removes the entry. Returns false if the
    /// name was invalid or the table is full.
    @discardableResult
    public mutating func setOverride(name: String, addresses: [IPAddress], profile: String) -> Bool {
        let normalized = DomainName.normalize(name)
        guard DomainName.isValid(normalized) else { return false }
        var table = overridesByProfile[profile] ?? [:]
        guard !addresses.isEmpty else { table[normalized] = nil; overridesByProfile[profile] = table.isEmpty ? nil : table; return true }
        guard table[normalized] != nil || table.count < Self.maxOverridesPerProfile else { return false }
        table[normalized] = addresses
        overridesByProfile[profile] = table
        return true
    }

    public mutating func removeOverride(named name: String, profile: String) {
        guard var table = overridesByProfile[profile] else { return }
        table[DomainName.normalize(name)] = nil
        overridesByProfile[profile] = table.isEmpty ? nil : table
    }

    /// The hosts-style overrides for one profile, keyed by exact normalized name. This is the hook the profile
    /// wiring will call with the active profile's name.
    public func overrides(forProfile profile: String) -> [String: [IPAddress]] { overridesByProfile[profile] ?? [:] }

    public func overrideAddresses(for name: String, profile: String) -> [IPAddress]? {
        overridesByProfile[profile]?[DomainName.normalize(name)]
    }

    /// The most specific blocked suffix covering `name`, or nil.
    ///
    /// Walking the labels from the left and testing each suffix against the set is O(labels) hash lookups instead
    /// of scanning the list, and finds the closest match first — which is the entry worth showing the user.
    public func blockedSuffix(for name: String) -> String? {
        let n = DomainName.normalize(name)
        guard !n.isEmpty, !blockedSuffixes.isEmpty else { return nil }
        let labels = n.split(separator: ".", omittingEmptySubsequences: false)
        var start = 0
        while start < labels.count {
            let candidate = labels[start...].joined(separator: ".")
            if blockedSuffixes.contains(candidate) { return candidate }
            start += 1
        }
        return nil
    }

    public func isBlocked(_ name: String) -> Bool { blockedSuffix(for: name) != nil }

    /// Decides one query under the profile that is active right now.
    public func evaluate(_ query: DNSPacket, activeProfile: String) -> DNSFirewallDecision {
        // Only queries have a decision to make. A response arriving here is a wiring bug upstream of this core;
        // forwarding it is the least harmful reading, and `isQuery` is the caller's own guard.
        guard query.isQuery, let question = query.question else { return .forward }
        let byName = evaluate(name: question.name, activeProfile: activeProfile)
        if case .overridden = byName { return byName }
        guard blockedTypes.contains(question.type.rawValue) else { return byName }
        let type = DNSRecordType.blockable.first { $0.code == question.type.rawValue }?.name ?? question.type.description
        return .blocked(matched: "\(type) records", action: .noData)
    }

    public func evaluate(name: String, activeProfile: String) -> DNSFirewallDecision {
        let n = DomainName.normalize(name)
        if let addresses = overrideAddresses(for: n, profile: activeProfile), !addresses.isEmpty { return .overridden(addresses) }
        if let matched = blockedSuffix(for: n) { return .blocked(matched: matched, action: blockAction) }
        return .forward
    }
}

// MARK: - Upstream configuration

/// Where to relay a query that was not blocked.
///
/// A config value, not a client: choosing, connecting and failing over belong to the transport layer, which does
/// not exist yet. `order` in `DNSUpstreamSet` is the failover priority the transport will walk.
public struct DNSUpstream: Sendable, Hashable, CustomStringConvertible {
    public enum Kind: Sendable, Hashable {
        /// Plaintext UDP/TCP DNS. Visible to the network; the honest default only when nothing better is configured.
        case plain(host: String, port: UInt16)
        /// DNS over TLS (RFC 7858).
        case dot(host: String, port: UInt16)
        /// DNS over HTTPS (RFC 8484), wireformat endpoint.
        case doh(url: String)
    }

    public let kind: Kind
    /// A short name for the UI ("Cloudflare"), never used for decisions.
    public let label: String?

    public static let maxHostBytes = 253
    public static let maxURLChars = 2_048

    /// Validates before handing back a value: no whitespace, bounded lengths, a port that can be bound, and for
    /// DoH an `https://` URL with a host. `http://` is refused — a "private" resolver transport that is not.
    public init?(_ kind: Kind, label: String? = nil) {
        switch kind {
        case .plain(let host, let port), .dot(let host, let port):
            guard port != 0, Self.isValidHost(host) else { return nil }
        case .doh(let url):
            guard url.count <= Self.maxURLChars, !url.contains(where: \.isWhitespace),
                  let components = URLComponents(string: url), components.scheme?.lowercased() == "https",
                  let host = components.host, Self.isValidHost(host) else { return nil }
        }
        self.kind = kind
        self.label = label.flatMap { $0.isEmpty ? nil : $0 }
    }

    private static func isValidHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= maxHostBytes, !host.contains(where: \.isWhitespace) else { return false }
        return IPAddress(host) != nil || DomainName.isValid(host)
    }

    public var host: String? {
        switch kind { case .plain(let host, _), .dot(let host, _): host; case .doh: URLComponents(string: url)?.host }
    }

    public var port: UInt16? {
        switch kind { case .plain(_, let port), .dot(_, let port): port; case .doh: nil }
    }

    public var url: String { if case .doh(let url) = kind { url } else { "" } }

    /// One line of user input: `1.1.1.1`, `resolver.example:5353`, `resolver.example:853` (port 853 means DoT,
    /// per RFC 7858) or `https://dns.google/dns-query`. Returns nil rather than guessing a transport.
    ///
    /// This line format has no bracket rule, so an IPv6 resolver — full of colons — is rejected instead of
    /// mis-read. The model itself takes IPv6 hosts through the explicit `Kind` constructors.
    public static func parse(_ text: String) -> DNSUpstream? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(where: \.isWhitespace) else { return nil }
        if trimmed.lowercased().hasPrefix("https://") { return DNSUpstream(.doh(url: trimmed)) }
        if trimmed.lowercased().hasPrefix("http://") { return nil }
        let parts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2, let host = parts.first.map(String.init), !host.isEmpty else { return nil }
        var port: UInt16 = 53
        if parts.count == 2 {
            guard let parsed = UInt16(parts[1]), parsed != 0 else { return nil }
            port = parsed
        }
        return DNSUpstream(port == 853 ? .dot(host: host, port: port) : .plain(host: host, port: port))
    }

    private static func checked(_ kind: Kind, label: String) -> DNSUpstream {
        guard let value = DNSUpstream(kind, label: label) else {
            preconditionFailure("hard-coded upstream preset no longer validates: \(kind)")
        }
        return value
    }

    // Curated keyless DoH endpoints — the same four Wiretap's proxy presets (`DOH_PRESETS` in
    // `backend/detection/dnsfw.py`). Presets only: picking the default is a UI decision, not a core one.
    public static let cloudflare = checked(.doh(url: "https://1.1.1.1/dns-query"), label: "Cloudflare")
    public static let cloudflareFamily = checked(.doh(url: "https://family.cloudflare-dns.com/dns-query"), label: "Cloudflare Family")
    public static let quad9 = checked(.doh(url: "https://dns.quad9.net/dns-query"), label: "Quad9")
    public static let google = checked(.doh(url: "https://dns.google/dns-query"), label: "Google")

    public var description: String {
        let named: String
        switch kind {
        case .plain(let host, let port): named = port == 53 ? "UDP \(host)" : "UDP \(host):\(port)"
        case .dot(let host, let port): named = port == 853 ? "DoT \(host)" : "DoT \(host):\(port)"
        case .doh: named = "DoH \(url)"
        }
        return label.map { "\($0) (\(named))" } ?? named
    }
}

/// The upstreams to relay to, in failover order.
///
/// Four is a deliberate ceiling: past that, a user cannot reason about which resolver answered, and the failover
/// walk becomes a timeout wall before the last entry is ever tried.
public struct DNSUpstreamSet: Sendable, Hashable {
    public static let maximumUpstreams = 4

    public private(set) var upstreams: [DNSUpstream]

    /// nil when empty, over the ceiling, or when the same endpoint appears twice (a duplicate wastes a timeout
    /// slot instead of adding redundancy).
    public init?(_ upstreams: [DNSUpstream]) {
        guard !upstreams.isEmpty, upstreams.count <= Self.maximumUpstreams else { return nil }
        var seen = Set<DNSUpstream>()
        var kept: [DNSUpstream] = []
        for upstream in upstreams where seen.insert(upstream).inserted { kept.append(upstream) }
        guard kept.count == upstreams.count else { return nil }
        self.upstreams = kept
    }

    /// Parses one entry per line of user input, keeping the rejects so the UI can say why each line failed.
    public static func parse(_ text: String) -> (set: DNSUpstreamSet?, accepted: [String], rejected: [String]) {
        var accepted: [String] = [], rejected: [String] = [], parsed: [DNSUpstream] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if let upstream = DNSUpstream.parse(line) { parsed.append(upstream); accepted.append(line) }
            else { rejected.append(line) }
        }
        return (DNSUpstreamSet(parsed), accepted, rejected)
    }

    public var primary: DNSUpstream? { upstreams.first }

    /// The next upstream to try after `failed`, wrapping around. `nil` input gives the primary.
    public func next(after failed: DNSUpstream?) -> DNSUpstream? {
        guard !upstreams.isEmpty else { return nil }
        guard let failed, let index = upstreams.firstIndex(of: failed) else { return upstreams.first }
        return upstreams[(index + 1) % upstreams.count]
    }

    public var description: String { upstreams.map(\.description).joined(separator: " → ") }
}
