import Foundation

// MARK: - What the walk hands out

/// One packet's decoded addressing plus its payload bytes, as found in a capture file.
///
/// A pcap carries no process information, so nothing here names a pid — the honest answer for a
/// file written by a snapshot of this machine or by someone else's tcpdump.
public struct CapturePacket: Sendable, Hashable {
    public let timestamp: Date?
    public let srcIP: String
    public let dstIP: String
    /// `TCP`, `UDP`, `ICMP` or `ICMPv6`. Anything else produces no packet record at all: every
    /// rule below needs a port or an ICMP type to mean anything.
    public let transport: String
    public let srcPort: UInt16
    public let dstPort: UInt16
    /// Bytes after the IP and transport headers. For ICMP that is the echo body (after the 8-byte
    /// ICMP header), which is what the tunnelling rule measures.
    public let payload: [UInt8]
    public let icmpType: UInt8?
    public let icmpCode: UInt8?
    /// The TCP flags byte, when the record holds it.
    public internal(set) var tcpFlags: UInt8?
    /// Where the whole record sits in the file, its link type and its number from 1. Empty for built packets.
    public internal(set) var frame: Range<Int> = 0 ..< 0
    public internal(set) var linkType: UInt32 = 0
    public internal(set) var number = 0

    public init(timestamp: Date?, srcIP: String, dstIP: String, transport: String,
                srcPort: UInt16, dstPort: UInt16, payload: [UInt8],
                icmpType: UInt8?, icmpCode: UInt8?) {
        self.timestamp = timestamp; self.srcIP = srcIP; self.dstIP = dstIP; self.transport = transport
        self.srcPort = srcPort; self.dstPort = dstPort; self.payload = payload
        self.icmpType = icmpType; self.icmpCode = icmpCode
    }
}

public struct PcapWalkStats: Sendable, Hashable {
    /// Records whose body was fully present in the file.
    public let packetCount: Int
    /// True when the walk did not see the whole file: unreadable header, unsupported link type, a
    /// record cut short by end of file, trailing garbage, or the `maxPackets` ceiling.
    public let truncated: Bool

    public init(packetCount: Int, truncated: Bool) {
        self.packetCount = packetCount; self.truncated = truncated
    }
}

// MARK: - Signals

/// The payload-level families this scanner can raise from pcap bytes. Egron's filter path sees
/// flow metadata only, so none of these exist anywhere else in the product.
public enum PayloadSignalKind: String, Sendable, Hashable, CaseIterable {
    case tlsClientHello, c2Fingerprint, highEntropy, protocolMismatch, icmpTunnel, stratum

    public var title: String {
        switch self {
        case .tlsClientHello: "TLS Fingerprint"; case .c2Fingerprint: "C2 TLS Fingerprint"
        case .highEntropy: "High-Entropy Payload"; case .protocolMismatch: "Protocol Mismatch"
        case .icmpTunnel: "ICMP Tunnel"; case .stratum: "Mining Protocol"
        }
    }
}

/// One finding, carrying the evidence a UI needs to explain it. Optional fields stay `nil` when
/// the signal has no such evidence — nothing here is filled in with a guess.
public struct PayloadSignal: Sendable, Hashable {
    public let kind: PayloadSignalKind
    /// From the capture, not from the clock: replaying the same file yields the same signals.
    public let occurredAt: Date?
    public let srcIP: String
    public let dstIP: String
    public let transport: String
    /// The port the payload was sent *to*. A pcap carries no direction marker, so on a reply this
    /// is the local ephemeral port — one reason Wiretap's per-host cooldowns matter here.
    public let dstPort: UInt16
    /// One line of plain prose, naming the numbers that fired the rule.
    public let detail: String
    public let entropyBitsPerByte: Double?
    public let sni: String?
    public let ja3: String?
    public let ja4Lite: String?
    /// JA4-lite's two-character version tag ("13", "12"), not a prose name.
    public let tlsVersion: String?
    public let c2: C2Hit?
    /// Payload bytes the rule examined (each rule looks at a bounded head).
    public let payloadBytes: Int

    public init(kind: PayloadSignalKind, occurredAt: Date?, srcIP: String, dstIP: String,
                transport: String, dstPort: UInt16, detail: String, entropyBitsPerByte: Double? = nil,
                sni: String? = nil, ja3: String? = nil, ja4Lite: String? = nil, tlsVersion: String? = nil,
                c2: C2Hit? = nil, payloadBytes: Int = 0) {
        self.kind = kind; self.occurredAt = occurredAt; self.srcIP = srcIP; self.dstIP = dstIP
        self.transport = transport; self.dstPort = dstPort; self.detail = detail
        self.entropyBitsPerByte = entropyBitsPerByte; self.sni = sni; self.ja3 = ja3
        self.ja4Lite = ja4Lite; self.tlsVersion = tlsVersion; self.c2 = c2; self.payloadBytes = payloadBytes
    }
}

public struct PcapSignalReport: Sendable, Hashable {
    public let packetCount: Int
    /// True when the file was not read to the end, or the `maxSignals` ceiling cut findings off.
    public let truncated: Bool
    public let signals: [PayloadSignal]

    public init(packetCount: Int, truncated: Bool, signals: [PayloadSignal]) {
        self.packetCount = packetCount; self.truncated = truncated; self.signals = signals
    }
}

// MARK: - Scanner

/// Scans a capture file for payload-level signals — the pcap half of Egron's detection, which the
/// network extension can never do because it is a content filter with no payload visibility.
///
/// Wiretap's detector numbers are ported verbatim (entropy ≥4.7 bits/byte over a head of at least
/// 48 bytes capped at 64, 600 s per host; ICMP echo body ≥24 bytes with the 3rd hit inside 300 s;
/// C2 hit 300 s per (host, profile); protocol↔port table from `detection/protomatch.py`; stratum
/// markers from `detection/miner.py`) — Wiretap project, AGPL-3.0-or-later.
///
/// Two differences from the live reference, both forced by reading a file instead of a socket:
///
/// * **Cooldowns use capture timestamps, not the wall clock**, so a replay is deterministic. A
///   timestamp-less block (pcapng simple-packet blocks) gets one signal per key for the whole
///   file rather than an invented clock.
/// * **Direction is unknowable in a pcap**, so the "remote host" keys are the destination IP for
///   the transport rules and the address *pair* for ICMP. Server replies are analysed too, which
///   the cooldowns absorb.
///
/// Work is capped at `maxPacketCount` records, and every rule inspects a bounded head.
public enum PcapSignals {
    // MARK: Ceilings and ported thresholds

    /// Ceiling on scanned records. 20 k packets is minutes of live traffic; scanning more would
    /// make the UI wait without adding evidence. Hitting it sets `truncated`.
    public static let maxPacketCount = 20_000

    /// Shannon entropy at or above which a cleartext payload is called high-entropy.
    public static let entropyThreshold = 4.7
    /// Shortest head the entropy rule will judge. Wiretap's own floor is 48 bytes
    /// (`main.py:1477`), but this feature caps its work at a 64-byte sample, so Egron judges only
    /// a full window: strictly stricter than the reference, and it never fires on a shorter one.
    public static let entropyMinHeadBytes = 64
    /// Bytes of payload the entropy rule looks at.
    public static let entropyHeadBytes = 64
    /// DNS ports are structured-random by design, so Wiretap never entropy-checks them.
    public static let entropyExcludedPorts: Set<UInt16> = [53, 853]
    public static let entropyCooldown: TimeInterval = 600

    public static let protocolMismatchCooldown: TimeInterval = 600
    public static let c2Cooldown: TimeInterval = 300
    public static let stratumCooldown: TimeInterval = 600

    /// Echo-ish ICMP types whose body can hide a tunnel (request, reply, timestamp pair).
    public static let icmpTunnelTypes: Set<UInt8> = [0, 8, 13, 14]
    /// The ICMPv6 echo request and reply, which carry the same kind of body over IPv6.
    public static let icmpv6TunnelTypes: Set<UInt8> = [128, 129]
    /// Wiretap calls an echo body of 24 bytes or more "fat". Note `>=`, not `>`.
    public static let icmpMinBodyBytes = 24
    /// One fat echo is a diagnostic tool; the third inside the window is the pattern.
    public static let icmpTunnelHits = 3
    public static let icmpTunnelWindow: TimeInterval = 300

    /// Strong stratum markers are conclusive on their own (Wiretap `detection/miner.py`).
    public static let stratumStrongMarkers: [String] = ["mining.", "\"blob\"", "\"job_id\"", "\"seed_hash\""]
    /// Generic markers only count when two or more appear together.
    public static let stratumGenericMarkers: [String] = [
        "\"mining.subscribe\"", "\"mining.authorize\"", "\"mining.notify\"", "\"mining.set_difficulty\"",
        "\"mining.submit\"", "\"mining.ping\"", "mining.subscribe", "login", "\"blob\"", "\"job\"", "\"target\"",
    ]
    /// Known stratum/pool ports. A pool port alone never alerts — Wiretap's rule — so it only
    /// annotates a payload that already proved to be stratum.
    public static let miningPoolPorts: Set<UInt16> = [3333, 4444, 5555, 7777, 8333, 9999, 14433, 14444, 45560, 45700]

    /// HTTP method prefixes from Wiretap's `_HTTP_METHODS`.
    static let httpMethods: [String] = ["GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PATC", "TRAC", "CONN"]
    /// Ports expected to carry printable ASCII commands (Wiretap's `_ASCII_PORTS`).
    static let asciiPorts: [UInt16: String] = [21: "FTP", 25: "SMTP", 110: "POP3", 143: "IMAP", 587: "SMTP-submission"]
    /// For the reverse pass: ports these magics may legitimately ride. 853 joins 443 because
    /// Wiretap's own table already calls 853 a TLS port (DNS-over-TLS).
    static let httpPorts: Set<UInt16> = [80, 8080]
    static let tlsPorts: Set<UInt16> = [443, 853]

    // MARK: Entry points

    /// Walks the file and hands every decodable packet to `visit`.
    public static func packets(_ data: Data, maxPackets: Int = maxPacketCount,
                               into visit: (CapturePacket) -> Void) -> PcapWalkStats {
        let bytes = [UInt8](data)
        guard bytes.count >= globalHeaderSize else { return PcapWalkStats(packetCount: 0, truncated: true) }
        switch u32BE(bytes, 0) {
        case 0xa1b2_c3d4: return walkClassic(bytes, bigEndian: true, nanoseconds: false, maxPackets, visit)
        case 0xd4c3_b2a1: return walkClassic(bytes, bigEndian: false, nanoseconds: false, maxPackets, visit)
        case 0xa1b2_3c4d: return walkClassic(bytes, bigEndian: true, nanoseconds: true, maxPackets, visit)
        case 0x4d3c_b2a1: return walkClassic(bytes, bigEndian: false, nanoseconds: true, maxPackets, visit)
        case 0x0a0d_0d0a, 0x1a2b_3c4d, 0x4d3c_2b1a: return walkPcapng(bytes, maxPackets, visit)
        default: return PcapWalkStats(packetCount: 0, truncated: true)
        }
    }

    /// Scans a capture and returns its findings, oldest first.
    ///
    /// `c2Index` defaults to the shipped table; passing another one is how the parser → table →
    /// signal pipeline gets tested (see `C2Index`), and how a caller with a private table reuses it.
    public static func scan(_ data: Data, maxSignals: Int = 400,
                            c2Index: C2Index = C2Fingerprints.index) -> PcapSignalReport {
        var scanner = Scanner(limit: max(0, maxSignals), c2Index: c2Index)
        let stats = packets(data) { scanner.consume($0) }
        return PcapSignalReport(packetCount: stats.packetCount,
                                truncated: stats.truncated || scanner.capped,
                                signals: scanner.signals)
    }

    // MARK: - Pure rules (the unit-test surface)

    /// Shannon entropy in bits per byte: 0 for one repeated byte, 8 for 256 distinct ones.
    public static func shannonEntropy(_ bytes: ArraySlice<UInt8>) -> Double {
        guard !bytes.isEmpty else { return 0 }
        var frequency: [UInt8: Int] = [:]
        for byte in bytes { frequency[byte, default: 0] += 1 }
        let total = Double(bytes.count)
        var sum = 0.0
        for count in frequency.values {
            let p = Double(count) / total
            sum += p * log2(p)
        }
        return sum == 0 ? 0 : -sum          // one distinct byte would otherwise report -0.0
    }

    /// A plausible DNS message: ≥12-byte header, qdcount 1…32, and the first QNAME's label walk
    /// terminates inside the packet — Wiretap's `_looks_dns`, because a random blob almost never
    /// walks cleanly.
    public static func looksLikeDNS(_ head: ArraySlice<UInt8>) -> Bool {
        guard head.count >= 14 else { return false }
        let qd = Int(u16BE(head, head.startIndex + 4))
        guard (1 ... 32).contains(qd) else { return false }
        var offset = head.startIndex + 12
        for _ in 0 ..< 64 {
            if offset >= head.endIndex { return false }
            let length = Int(head[offset])
            if length == 0 || length & 0xC0 == 0xC0 { return true }
            if length > 63 || offset + 1 + length > head.endIndex { return false }
            offset += 1 + length
        }
        return false
    }

    /// The mismatch reason when the payload head does not fit the port, else `nil`.
    ///
    /// Half one is Wiretap's `protomatch.check` table with its reason strings kept verbatim.
    /// Half two — a recognised magic on a port that does not advertise it (HTTP off 80/8080, SSH
    /// off 22, DNS off 53, TLS off 443/853) — is Egron's addition for this feature; Wiretap only
    /// asks the other question. Both halves flag the *mismatch* and never name what the traffic
    /// really is, and exotic-but-legit traffic (WebSocket before its GET, MQTT on 443) can fire it
    /// once per host per cooldown window.
    ///
    /// `srcPort`, when known, keeps the reverse pass off server replies: a DNS answer, an HTTP
    /// response or a server banner travels *to* the client's ephemeral port, which says nothing
    /// about the service. Responses (an HTTP status line, a DNS message with the QR bit set) and
    /// payloads sent *from* the protocol's own port are never judged by the reverse pass.
    public static func protocolMismatchReason(transport: String, port: UInt16, srcPort: UInt16? = nil,
                                              head: ArraySlice<UInt8>) -> String? {
        guard !head.isEmpty, port != 0 else { return nil }
        let upper = transport.uppercased()
        let text = String(decoding: head.prefix(64), as: UTF8.self)
        let isHTTPResponse = text.hasPrefix("HTTP/")
        let isHTTP = httpMethods.contains { text.hasPrefix($0) } || isHTTPResponse
        let isTLS = TlsFingerprint.looksLikeTLSRecordHeader(head)
        let isSSH = text.hasPrefix("SSH-")
        let isDNS = looksLikeDNS(head)

        switch upper {
        case "TCP":
            switch port {
            case 80:  if !isHTTP { return "non-HTTP payload on tcp/80" }
            case 443: if !isTLS { return "non-TLS payload on tcp/443 (HTTPS port)" }
            case 853: if !isTLS { return "cleartext on tcp/853 (DNS-over-TLS port)" }
            case 22:  if !isSSH { return "non-SSH payload on tcp/22" }
            case 53:  if !isDNS { return "non-DNS payload on tcp/53" }
            default:
                if let expected = asciiPorts[port] {
                    let printable = head.prefix(64).allSatisfy { (32 ..< 127).contains($0) || [9, 10, 13].contains($0) }
                    if !printable { return "non-\(expected) payload on tcp/\(port) (expected printable commands)" }
                }
            }
        case "UDP":
            if port == 53, !isDNS { return "non-DNS payload on udp/53" }
        default: break
        }

        // Reverse pass (Egron's addition): only reached when the forward table stayed quiet.
        func sentFrom(_ ports: Set<UInt16>) -> Bool { srcPort.map(ports.contains) ?? false }
        let isDNSResponse = isDNS && head[head.startIndex + 2] & 0x80 != 0
        if isHTTP, !isHTTPResponse, !httpPorts.contains(port), !sentFrom(httpPorts) {
            return "HTTP payload on tcp/\(port), not an HTTP port"
        }
        if isSSH, port != 22, !sentFrom([22]) { return "SSH banner on tcp/\(port), not ssh" }
        if isTLS, !tlsPorts.contains(port), !sentFrom(tlsPorts) {
            return "TLS record on tcp/\(port), not an HTTPS port"
        }
        if isDNS, !isDNSResponse, upper == "UDP", port != 53, !sentFrom([53]) {
            return "DNS message on udp/\(port), not DNS"
        }
        return nil
    }

    /// The stratum marker that fired, or `nil`. Wiretap's rule: one strong marker alone, or two or
    /// more generic markers together — `"login"` beside `"job"` in a JSON-RPC body is the tell.
    public static func stratumMarker(in head: ArraySlice<UInt8>) -> String? {
        guard !head.isEmpty else { return nil }
        let text = String(decoding: head, as: UTF8.self)
        if let strong = stratumStrongMarkers.first(where: { text.contains($0) }) { return strong }
        let hits = stratumGenericMarkers.filter { text.contains($0) }
        return hits.count >= 2 ? hits.first : nil
    }

    /// `[UInt8]` conveniences for the four rule functions above: callers that hold a plain array
    /// (a decoded packet's payload) should not have to build a slice to ask a question.
    public static func shannonEntropy(_ bytes: [UInt8]) -> Double { shannonEntropy(bytes[0 ..< bytes.count]) }
    public static func looksLikeDNS(_ head: [UInt8]) -> Bool { looksLikeDNS(head[0 ..< head.count]) }
    public static func stratumMarker(in head: [UInt8]) -> String? { stratumMarker(in: head[0 ..< head.count]) }
    public static func protocolMismatchReason(transport: String, port: UInt16, srcPort: UInt16? = nil,
                                              head: [UInt8]) -> String? {
        protocolMismatchReason(transport: transport, port: port, srcPort: srcPort, head: head[0 ..< head.count])
    }

    // MARK: - Scan state

    private struct Scanner {
        var signals: [PayloadSignal] = []
        var capped = false
        let limit: Int
        let c2Index: C2Index
        var entropyAt: [String: Date] = [:]
        var mismatchAt: [String: Date] = [:]
        var c2At: [String: Date] = [:]
        var stratumAt: [String: Date] = [:]
        var seenHello: Set<String> = []
        /// Directional 5-tuples whose first payload has already been judged.
        var judgedFlows: Set<String> = []
        var icmpRun: [String: (hits: Int, since: Date?)] = [:]

        init(limit: Int, c2Index: C2Index) { self.limit = limit; self.c2Index = c2Index }

        mutating func consume(_ packet: CapturePacket) {
            guard signals.count < limit else { capped = true; return }
            if packet.transport == "ICMP" || packet.transport == "ICMPv6" { icmp(packet); return }
            guard !packet.payload.isEmpty else { return }
            // Only the first payload of each direction of a flow starts an application message.
            // Later segments continue a stream, or the body of a TLS record split across segments,
            // and judging them as a fresh cleartext head reports ciphertext as an anomaly.
            let flow = "\(packet.transport)|\(packet.srcIP)|\(packet.srcPort)|\(packet.dstIP)|\(packet.dstPort)"
            let isFirstPayload = judgedFlows.insert(flow).inserted

            // The 64-byte head is what the cleartext rules judge (Wiretap's `app_head` cap). TLS
            // parsing gets the whole payload: a ClientHello is far longer than 64 bytes, and this
            // parser refuses a truncated record rather than hashing half of one.
            let full = packet.payload[0 ..< packet.payload.count]
            let head = packet.payload[0 ..< min(packet.payload.count, entropyHeadBytes)]
            if TlsFingerprint.looksLikeTLSRecord(head) { tlsClientHello(packet, payload: full); return }
            // ChangeCipherSpec, alerts and application data are TLS too: encrypted, never judged.
            if TlsFingerprint.looksLikeTLSRecordHeader(head) { return }
            guard isFirstPayload else { return }
            // Everything below is cleartext-only by design: judged ciphertext would be noise.

            if packet.transport == "TCP", !entropyExcludedPorts.contains(packet.dstPort),
               head.count >= entropyMinHeadBytes {
                let bits = shannonEntropy(head)
                if bits >= entropyThreshold,
                   Scanner.allow(&entropyAt, packet.dstIP, cooldown: entropyCooldown, at: packet.timestamp) {
                    add(PayloadSignal(kind: .highEntropy, occurredAt: packet.timestamp,
                                      srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                                      dstPort: packet.dstPort,
                                      // Interpolated rather than one `String(format:)`: `%s` against a
                                      // Swift String passes a Swift value where a C string pointer is
                                      // expected and crashes the process — a real fault this line used
                                      // to have, caught by the entropy tests.
                                      detail: "\(String(format: "%.1f", bits)) bits/byte over "
                                            + "\(head.count) cleartext bytes on \(packet.transport)/\(packet.dstPort)",
                                      entropyBitsPerByte: (bits * 100).rounded() / 100,
                                      payloadBytes: head.count))
                }
            }

            if let reason = protocolMismatchReason(transport: packet.transport, port: packet.dstPort,
                                                   srcPort: packet.srcPort, head: head),
               Scanner.allow(&mismatchAt, "\(packet.dstIP)|\(packet.dstPort)",
                             cooldown: protocolMismatchCooldown, at: packet.timestamp) {
                add(PayloadSignal(kind: .protocolMismatch, occurredAt: packet.timestamp,
                                  srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                                  dstPort: packet.dstPort, detail: reason, payloadBytes: head.count))
            }

            if packet.transport == "TCP", let marker = stratumMarker(in: head),
               Scanner.allow(&stratumAt, packet.dstIP, cooldown: stratumCooldown, at: packet.timestamp) {
                let pool = miningPoolPorts.contains(packet.dstPort) ? ", known mining-pool port" : ""
                add(PayloadSignal(kind: .stratum, occurredAt: packet.timestamp, srcIP: packet.srcIP,
                                  dstIP: packet.dstIP, transport: packet.transport, dstPort: packet.dstPort,
                                  detail: "cleartext stratum mining protocol (\(marker)) on tcp/\(packet.dstPort)\(pool)",
                                  payloadBytes: head.count))
            }
        }

        /// One `.tlsClientHello` per (host, JA3) pair per file — every HTTPS connection emits a
        /// ClientHello, and repeating the same one each second is noise, not evidence. C2 hits keep
        /// Wiretap's own 300 s per (host, profile) window instead, because they are the alarm.
        mutating func tlsClientHello(_ packet: CapturePacket, payload: ArraySlice<UInt8>) {
            guard let hello = TlsFingerprint.clientHello(payload) else { return }
            // Hoisted out of the `if let … , Scanner.allow(&c2At, …)` condition: reading a stored
            // property of `self` while another property is passed `inout` is an overlapping access.
            let hit = c2Index.lookup(ja3: hello.ja3, ja4: hello.ja4Lite)
            if let hit, Scanner.allow(&c2At, "\(packet.dstIP)|\(hit.name)",
                                      cooldown: c2Cooldown, at: packet.timestamp) {
                add(PayloadSignal(kind: .c2Fingerprint, occurredAt: packet.timestamp,
                                  srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                                  dstPort: packet.dstPort,
                                  detail: "C2 TLS fingerprint: \(hit.name) (\(hit.framework)) matched by "
                                        + hit.matchedBy.rawValue.uppercased(),
                                  sni: hello.sni, ja3: hello.ja3, ja4Lite: hello.ja4Lite,
                                  tlsVersion: hello.versionAbbrev, c2: hit, payloadBytes: payload.count))
            }
            guard seenHello.insert("\(packet.dstIP)|\(hello.ja3)").inserted else { return }
            let alpn = hello.alpnProtocols.first.map { ", ALPN \($0)" } ?? ""
            add(PayloadSignal(kind: .tlsClientHello, occurredAt: packet.timestamp,
                              srcIP: packet.srcIP, dstIP: packet.dstIP, transport: packet.transport,
                              dstPort: packet.dstPort,
                              detail: "ClientHello TLS \(hello.versionAbbrev), \(hello.ciphers.count) ciphers, "
                                    + "\(hello.extensions.count) extensions\(alpn)",
                              sni: hello.sni, ja3: hello.ja3, ja4Lite: hello.ja4Lite,
                              tlsVersion: hello.versionAbbrev, payloadBytes: payload.count))
        }

        /// Wiretap's rule: echo-ish types with a body of at least 24 bytes, alerting on the third
        /// inside 300 s. Keyed by the address *pair* because a pcap does not say which end is local.
        mutating func icmp(_ packet: CapturePacket) {
            let tunnelTypes = packet.transport == "ICMPv6" ? icmpv6TunnelTypes : icmpTunnelTypes
            guard let type = packet.icmpType, tunnelTypes.contains(type),
                  packet.payload.count >= icmpMinBodyBytes else { return }
            let key = [packet.srcIP, packet.dstIP].sorted().joined(separator: "|")
            var run = icmpRun[key] ?? (0, nil)
            if let since = run.since, let now = packet.timestamp,
               now.timeIntervalSince(since) > icmpTunnelWindow { run = (0, nil) }
            run.hits += 1
            if run.since == nil { run.since = packet.timestamp }
            icmpRun[key] = run
            guard run.hits == icmpTunnelHits else { return }
            add(PayloadSignal(kind: .icmpTunnel, occurredAt: packet.timestamp, srcIP: packet.srcIP,
                              dstIP: packet.dstIP, transport: packet.transport, dstPort: 0,
                              detail: "repeated fat ICMP echo payloads (\(packet.payload.count) B), "
                                    + "hit #\(run.hits) within \(Int(icmpTunnelWindow)) s",
                              payloadBytes: packet.payload.count))
        }

        /// Cooldown gate. A `nil` capture timestamp means "one signal per key for the whole file":
        /// inventing a clock for a timestamp-less block would be worse than being quiet.
        /// Static so the table it mutates can be passed by reference without aliasing `self`.
        private static func allow(_ table: inout [String: Date], _ key: String, cooldown: TimeInterval,
                                  at moment: Date?) -> Bool {
            guard let moment else { return table.updateValue(Date(timeIntervalSince1970: 0), forKey: key) == nil }
            if let last = table[key], moment.timeIntervalSince(last) <= cooldown { return false }
            table[key] = moment
            return true
        }

        mutating func add(_ signal: PayloadSignal) {
            guard signals.count < limit else { capped = true; return }
            signals.append(signal)
        }
    }
}

// MARK: - The walk: classic pcap and pcapng

/// Deliberately its own walk rather than a seam into `PcapReader`: that reader's job is a bounded
/// text digest and exposes no packet bytes, and opening its internals would let a change there
/// silently break payload signals. Both walks agree on the formats and link types they accept, and
/// both report what they could not read instead of inventing packets.
extension PcapSignals {
    /// `DLT_RAW` plus the historical raw-IP numbers, exactly as `PcapReader` accepts them.
    static let rawIPLinkTypes: Set<UInt32> = [101, 12, 14, 228, 229]
    static let ethernetLinkType: UInt32 = 1
    /// `DLT_NULL` and `DLT_LOOP`: a 4-byte address-family word, then the IP header.
    static let nullLinkTypes: Set<UInt32> = [0, 108]
    static let globalHeaderSize = 24
    static let recordHeaderSize = 16

    private static func interpretable(_ linkType: UInt32) -> Bool {
        rawIPLinkTypes.contains(linkType) || linkType == ethernetLinkType || nullLinkTypes.contains(linkType)
    }

    private static func walkClassic(_ bytes: [UInt8], bigEndian: Bool, nanoseconds: Bool,
                                    _ maxPackets: Int, _ visit: (CapturePacket) -> Void) -> PcapWalkStats {
        let linkType = u32File(bytes, 20, bigEndian)
        var truncated = !interpretable(linkType)
        var offset = globalHeaderSize
        var count = 0
        let scale: Double = nanoseconds ? 1_000_000_000 : 1_000_000

        while offset + recordHeaderSize <= bytes.count {
            let seconds = Double(u32File(bytes, offset, bigEndian))
            let subSecond = Double(u32File(bytes, offset + 4, bigEndian))
            let included = Int(u32File(bytes, offset + 8, bigEndian))
            let body = offset + recordHeaderSize
            guard body + included <= bytes.count else { truncated = true; break }   // record cut by EOF

            count += 1
            if interpretable(linkType) {
                let moment = Date(timeIntervalSince1970: seconds + subSecond / scale)
                if var packet = network(bytes, body, body + included, linkType: linkType, timestamp: moment) {
                    packet.frame = body ..< body + included; packet.linkType = linkType; packet.number = count
                    visit(packet)
                }
            }
            offset = body + included
            if count >= maxPackets { truncated = true; break }
        }
        if offset != bytes.count { truncated = true }        // trailing bytes too short for a record
        return PcapWalkStats(packetCount: count, truncated: truncated)
    }

    private static func walkPcapng(_ bytes: [UInt8], _ maxPackets: Int,
                                   _ visit: (CapturePacket) -> Void) -> PcapWalkStats {
        var offset = 0, count = 0, truncated = false, bigEndian = false
        // Set by a packet on an interface whose link type cannot be decoded. The walk goes on, so
        // packets on the other interfaces of the same file are still visited.
        var partial = false
        // One entry per interface description in the section: link type plus `if_tsresol` scale.
        var interfaces: [(linkType: UInt32, scale: Double)] = []

        while offset + 12 <= bytes.count {
            if u32BE(bytes, offset) == 0x0a0d_0d0a {                   // section header: palindromic type
                switch u32BE(bytes, offset + 8) {
                case 0x1a2b_3c4d: bigEndian = true
                case 0x4d3c_2b1a: bigEndian = false
                default: truncated = true                              // corrupt byte-order magic
                }
                interfaces = []
                if truncated { break }
            }
            let type = u32File(bytes, offset, bigEndian)
            let total = Int(u32File(bytes, offset + 4, bigEndian))
            guard total >= 12, offset + total <= bytes.count else { truncated = true; break }

            switch type {
            case 0x0000_0001:                                         // interface description
                var scale = 1e-6
                var option = offset + 16
                while option + 4 <= offset + total - 4 {
                    let code = Int(u16File(bytes, option, bigEndian))
                    let length = Int(u16File(bytes, option + 2, bigEndian))
                    guard option + 4 + length <= offset + total - 4 else { truncated = true; break }
                    if code == 9, length >= 1 {                        // if_tsresol
                        let raw = Int(bytes[option + 4])
                        scale = raw & 0x80 != 0 ? pow(2, -Double(raw & 0x7f)) : pow(10, -Double(raw))
                    }
                    option += 4 + ((length + 3) / 4) * 4               // options are 4-byte padded
                }
                interfaces.append((linkType: UInt32(u16File(bytes, offset + 8, bigEndian)), scale: scale))

            case 0x0000_0006, 0x0000_0003:                             // enhanced / simple packet block
                let enhanced = type == 0x0000_0006
                // EPB: id, ts high, ts low, captured length, original length, data.
                // SPB: original length, data; the captured length is what the block holds.
                let dataOffset = enhanced ? 28 : 12
                // The fixed fields must fit inside the block before any of them is read.
                guard total >= dataOffset + 4 else { truncated = true; break }
                let interfaceID = enhanced ? Int(u32File(bytes, offset + 8, bigEndian)) : 0
                let included = enhanced
                    ? Int(u32File(bytes, offset + 20, bigEndian))
                    : min(Int(u32File(bytes, offset + 8, bigEndian)), total - dataOffset - 4)
                guard interfaceID < interfaces.count, !truncated,
                      offset + dataOffset + included <= offset + total - 4 else { truncated = true; break }

                count += 1
                var moment: Date?
                if enhanced {                                          // simple packets carry no timestamp
                    let ticks = Double((UInt64(u32File(bytes, offset + 12, bigEndian)) << 32)
                                     | UInt64(u32File(bytes, offset + 16, bigEndian)))
                    moment = Date(timeIntervalSince1970: ticks * interfaces[interfaceID].scale)
                }
                let linkType = interfaces[interfaceID].linkType
                if !interpretable(linkType) { partial = true }
                else if var packet = network(bytes, offset + dataOffset, offset + dataOffset + included,
                                             linkType: linkType, timestamp: moment) {
                    packet.frame = offset + dataOffset ..< offset + dataOffset + included
                    packet.linkType = linkType; packet.number = count
                    visit(packet)
                }
                if count >= maxPackets { truncated = true }

            default:
                break                                                  // name records, statistics, custom
            }
            offset += total
            if truncated { break }
        }
        if offset != bytes.count { truncated = true }
        return PcapWalkStats(packetCount: count, truncated: truncated || partial)
    }

    // MARK: Packet decoding

    /// `nil` when no IPv4/IPv6 header sits at the link type's network offset.
    private static func network(_ bytes: [UInt8], _ start: Int, _ end: Int,
                                linkType: UInt32, timestamp: Date?) -> CapturePacket? {
        var ip = start
        if linkType == ethernetLinkType {
            guard end >= start + 14 else { return nil }
            ip = start + 14
            var etherType = Int(u16BE(bytes, start + 12))
            while etherType == 0x8100 || etherType == 0x88a8 {
                guard ip + 4 <= end else { return nil }
                etherType = Int(u16BE(bytes, ip + 2))
                ip += 4
            }
            // An MPLS label stack carries no ethertype: 4-byte entries until the bottom-of-stack bit.
            if etherType == 0x8847 {
                var bottom = false
                while !bottom {
                    guard ip + 4 <= end else { return nil }
                    bottom = bytes[ip + 2] & 0x01 != 0
                    ip += 4
                }
            }
        } else if nullLinkTypes.contains(linkType) {
            ip = start + 4
        }
        guard ip < end else { return nil }
        switch bytes[ip] >> 4 {
        case 4: return ipv4(bytes, ip, end, timestamp)
        case 6: return ipv6(bytes, ip, end, timestamp)
        default: return nil
        }
    }

    private static func ipv4(_ bytes: [UInt8], _ i: Int, _ end: Int, _ stamp: Date?) -> CapturePacket? {
        let headerLength = Int(bytes[i] & 0x0f) * 4
        guard headerLength >= 20, i + headerLength <= end else { return nil }
        let totalLength = Int(u16BE(bytes, i + 2))
        // A 0 or oversized total length (GSO/offload captures) means "trust the record length".
        let outer = totalLength >= headerLength ? min(end, i + totalLength) : end
        // A non-first fragment has no transport header; reading one would invent ports and payload.
        if Int(u16BE(bytes, i + 6)) & 0x1fff != 0 { return nil }
        return transport(bytes, at: i + headerLength, end: outer, proto: Int(bytes[i + 9]),
                         src: address(bytes[i + 12 ..< i + 16]), dst: address(bytes[i + 16 ..< i + 20]),
                         stamp: stamp)
    }

    private static func ipv6(_ bytes: [UInt8], _ i: Int, _ end: Int, _ stamp: Date?) -> CapturePacket? {
        guard i + 40 <= end else { return nil }
        let src = address(bytes[i + 8 ..< i + 24])
        let dst = address(bytes[i + 24 ..< i + 40])
        let payloadLength = Int(u16BE(bytes, i + 4))
        let outer = payloadLength > 0 ? min(end, i + 40 + payloadLength) : end
        var next = Int(bytes[i + 6])
        var p = i + 40

        while true {
            switch next {
            case 0, 43, 60:                                           // hop-by-hop, routing, destination options
                guard p + 2 <= outer else { return nil }
                let length = (Int(bytes[p + 1]) + 1) * 4
                next = Int(bytes[p]); p += length
            case 51:                                                  // AH
                guard p + 2 <= outer else { return nil }
                let length = (Int(bytes[p + 1]) + 2) * 4
                next = Int(bytes[p]); p += length
            case 44:                                                  // fragmentation
                guard p + 8 <= outer else { return nil }
                if Int(u16BE(bytes, p + 2)) & 0xfff8 != 0 { return nil }
                next = Int(bytes[p]); p += 8
            case 50: return nil                                       // ESP is encrypted: guessing is fiction
            default:
                return transport(bytes, at: p, end: outer, proto: next, src: src, dst: dst, stamp: stamp)
            }
            if p > outer { return nil }
        }
    }

    private static func transport(_ bytes: [UInt8], at p: Int, end: Int, proto: Int,
                                  src: String, dst: String, stamp: Date?) -> CapturePacket? {
        switch proto {
        case 6:                                                       // TCP
            guard p + 4 <= end else { return nil }
            // A snaplen-cut header can leave the ports but not the data offset: assume the 20-byte
            // minimum and report whatever payload the record still holds.
            let offset = p + 12 < end ? max(Int(bytes[p + 12] >> 4) * 4, 20) : 20
            let payloadStart = min(p + offset, end)
            var packet = CapturePacket(timestamp: stamp, srcIP: src, dstIP: dst, transport: "TCP",
                                       srcPort: u16BE(bytes, p), dstPort: u16BE(bytes, p + 2),
                                       payload: Array(bytes[payloadStart ..< end]), icmpType: nil, icmpCode: nil)
            packet.tcpFlags = p + 13 < end ? bytes[p + 13] : nil
            return packet
        case 17:                                                      // UDP
            guard p + 4 <= end else { return nil }
            var payloadEnd = end
            if p + 6 <= end {
                let declared = Int(u16BE(bytes, p + 4))                // UDP length counts its own header
                if declared >= 8 { payloadEnd = min(end, p + declared) }
            }
            let payloadStart = min(p + 8, end)
            return CapturePacket(timestamp: stamp, srcIP: src, dstIP: dst, transport: "UDP",
                                 srcPort: u16BE(bytes, p), dstPort: u16BE(bytes, p + 2),
                                 payload: Array(bytes[payloadStart ..< max(payloadStart, payloadEnd)]),
                                 icmpType: nil, icmpCode: nil)
        case 1, 58:                                                   // ICMP / ICMPv6
            guard p + 2 <= end else { return nil }
            let bodyStart = min(p + 8, end)
            return CapturePacket(timestamp: stamp, srcIP: src, dstIP: dst,
                                 transport: proto == 58 ? "ICMPv6" : "ICMP",
                                 srcPort: 0, dstPort: 0, payload: Array(bytes[bodyStart ..< end]),
                                 icmpType: bytes[p], icmpCode: bytes[p + 1])
        default:
            return nil                                                 // no ports, nothing the rules can judge
        }
    }

    // MARK: Numbers and addresses

    private static func u16BE(_ bytes: [UInt8], _ i: Int) -> UInt16 {
        (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
    }

    private static func u16BE(_ bytes: ArraySlice<UInt8>, _ i: Int) -> UInt16 {
        (UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1])
    }

    private static func u32BE(_ bytes: [UInt8], _ i: Int) -> UInt32 {
        (UInt32(bytes[i]) << 24) | (UInt32(bytes[i + 1]) << 16) | (UInt32(bytes[i + 2]) << 8) | UInt32(bytes[i + 3])
    }

    /// pcap/pcapng length fields follow the byte order the magic declares.
    private static func u32File(_ bytes: [UInt8], _ i: Int, _ bigEndian: Bool) -> UInt32 {
        let value = u32BE(bytes, i)
        return bigEndian ? value
            : (value & 0xff) << 24 | ((value >> 8) & 0xff) << 16 | ((value >> 16) & 0xff) << 8 | ((value >> 24) & 0xff)
    }

    private static func u16File(_ bytes: [UInt8], _ i: Int, _ bigEndian: Bool) -> UInt16 {
        let low = UInt16(bytes[i]), high = UInt16(bytes[i + 1])
        return bigEndian ? (low << 8) | high : (high << 8) | low
    }

    private static func address(_ bytes: ArraySlice<UInt8>) -> String {
        if bytes.count == 4 { return bytes.map(String.init).joined(separator: ".") }
        var groups: [String] = []
        var g = bytes.startIndex
        while g + 1 < bytes.endIndex { groups.append(String(format: "%x", Int(u16BE(bytes, g)))); g += 2 }
        // Collapse the longest zero run to `::`, as `inet_ntop` does, so the UI and any later
        // string comparison see one spelling of an address.
        var bestStart = -1, bestLength = 0, start = -1
        for (index, group) in groups.enumerated() {
            if group == "0" {
                if start < 0 { start = index }
                if index - start + 1 > bestLength { bestLength = index - start + 1; bestStart = start }
            } else { start = -1 }
        }
        guard bestLength >= 2 else { return groups.joined(separator: ":") }
        let head = groups.prefix(bestStart).joined(separator: ":")
        let tail = groups.suffix(groups.count - bestStart - bestLength).joined(separator: ":")
        return "\(head)::\(tail)"
    }
}
