import Foundation
import Testing
@testable import EgronCore

// MARK: - Test-side pcap construction

/// One pcap record as it should be written into a crafted image. `incl`/`orig` override the
/// length fields so snaplen-cut and EOF-cut records can be faked.
private struct Rec {
    var seconds: UInt32 = 1_800_000_000
    var micros: UInt32 = 0
    var body: [UInt8]
    var incl: UInt32? = nil
    var orig: UInt32? = nil
}

private func be32(_ value: UInt32) -> [UInt8] {
    [UInt8(value >> 24), UInt8((value >> 16) & 0xff), UInt8((value >> 8) & 0xff), UInt8(value & 0xff)]
}

private func le32(_ value: UInt32) -> [UInt8] { Array(be32(value).reversed()) }

private func be16(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xff)] }

/// A complete pcap image: 24-byte global header plus records, in either byte order.
private func image(magic: UInt32 = 0xa1b2_c3d4, bigEndian: Bool = true, linkType: UInt32 = 101,
                   version: [UInt8] = [0x00, 0x02, 0x00, 0x04], records: [Rec]) -> Data {
    func word(_ value: UInt32) -> [UInt8] { bigEndian ? be32(value) : le32(value) }
    var out: [UInt8] = be32(magic) + version + word(0) + word(0) + word(262_144) + word(linkType)
    for record in records {
        let length = UInt32(record.body.count)
        out += word(record.seconds) + word(record.micros)
        out += word(record.incl ?? length) + word(record.orig ?? length)
        out += record.body
    }
    return Data(out)
}

/// IPv4 header + 20-byte TCP header + payload. Checksums are left zero: the reader does not validate them.
private func ipv4TCP(src: [UInt8], dst: [UInt8], srcPort: UInt16, dstPort: UInt16, payload: [UInt8]) -> [UInt8] {
    var out: [UInt8] = [0x45, 0x00]
    out += be16(UInt16(20 + 20 + payload.count))
    out += be16(0) + be16(0x4000)
    out += [64, 6]
    out += be16(0)
    out += src + dst
    out += be16(srcPort) + be16(dstPort)
    out += be32(0) + be32(0)                        // seq, ack
    out += [0x50, 0x18] + be16(65_535) + be16(0) + be16(0)
    out += payload
    return out
}

private func ethernet(_ packet: [UInt8], etherType: UInt16 = 0x0800) -> [UInt8] {
    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55] + be16(etherType) + packet
}

private func flow(host: String?, ip: String, port: UInt16, transport: TransportProtocol = .tcp,
                  first: Date, last: Date? = nil) -> Connection {
    let app = AppIdentity(name: "ReaderTest", path: "/usr/bin/readertest", signing: CodeSigning(kind: .unsigned))
    let verdict = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
    return Connection(app: app, endpoint: Endpoint(host: host, ip: ip, port: port, transport: transport),
                      firstSeen: first, lastSeen: last, verdict: verdict)
}

@Suite("Pcap reader and LLM digest")
struct PcapReaderTests {
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    // MARK: (a) round trip through PcapWriter

    @Test("PcapWriter output reads back: counts, 5-tuples and timestamps line up")
    func roundTripThroughTheWriter() throws {
        let https = flow(host: "mirror.example.org", ip: "203.0.113.24", port: 443, first: Self.t0)
        let dns = flow(host: nil, ip: "1.1.1.1", port: 53, transport: .udp,
                       first: Self.t0.addingTimeInterval(0.5), last: Self.t0.addingTimeInterval(30.5))
        let unparsable = flow(host: nil, ip: "not-an-address", port: 443, first: Self.t0)

        let summary = PcapReader.summarize(PcapWriter.data(connections: [https, dns, unparsable]))

        #expect(summary.packetCount == 3, "https: 1 pseudo-packet, dns: firstSeen + lastSeen")
        #expect(!summary.truncated)
        #expect(summary.droppedOrTruncated == 0)
        #expect(summary.asciiStrings.isEmpty, "the writer's pseudo-packets carry no payload")

        let first = try #require(summary.firstSeen), last = try #require(summary.lastSeen)
        #expect(abs(first.timeIntervalSince(Self.t0)) < 1)
        #expect(abs(last.timeIntervalSince(Self.t0.addingTimeInterval(30.5))) < 1)
        #expect(last >= first)

        let http = try #require(summary.flows.first { $0.dst == "203.0.113.24" })
        #expect(http.src == "127.0.0.1")                       // the writer's honest local placeholder
        #expect(http.srcPort == 0 && http.dstPort == 443 && http.transport == "TCP")
        #expect(http.packets == 1 && http.bytes == 40)

        let query = try #require(summary.flows.first { $0.dst == "1.1.1.1" })
        #expect(query.dstPort == 53 && query.transport == "UDP")
        #expect(query.packets == 2 && query.bytes == 56)        // 2 × 28 B

        // IPv6 pseudo-packets come back as IPv6 5-tuples, with `::` compressed.
        let v6 = flow(host: "v6.example", ip: "2001:db8::42", port: 443, first: Self.t0)
        let v6Summary = PcapReader.summarize(PcapWriter.data(connections: [v6]))
        let v6Flow = try #require(v6Summary.flows.first)
        #expect(v6Flow.src == "::1" && v6Flow.dst == "2001:db8::42" && v6Flow.dstPort == 443)
        #expect(v6Summary.packetCount == 1 && !v6Summary.truncated)
    }

    // MARK: (b) real payload strings

    @Test("A crafted HTTP request in a packet body surfaces as one payload string")
    func payloadStringsSkipTheHeaders() throws {
        let request = Array("GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)
        let body = ipv4TCP(src: [198, 51, 100, 7], dst: [93, 184, 216, 34],
                           srcPort: 51_234, dstPort: 80, payload: request)
        let summary = PcapReader.summarize(image(records: [Rec(body: body)]))

        #expect(summary.asciiStrings.contains("GET /index.html HTTP/1.1"))
        #expect(summary.asciiStrings.contains("Host: example.org"))
        // The IP/TCP header region is skipped, so the payload's first run leads the list.
        #expect(summary.asciiStrings.first == "GET /index.html HTTP/1.1")

        let flowStat = try #require(summary.flows.first)
        #expect(flowStat.src == "198.51.100.7" && flowStat.dst == "93.184.216.34")
        #expect(flowStat.srcPort == 51_234 && flowStat.dstPort == 80 && flowStat.transport == "TCP")
        #expect(flowStat.packets == 1 && flowStat.bytes == body.count)
        #expect(!summary.truncated && summary.packetCount == 1)
    }

    @Test("Runs shorter than the floor, and runs past the cap, are dropped")
    func stringCaps() throws {
        let long = Array(String(repeating: "x", count: 200).utf8)
        var records: [Rec] = []
        for port in [UInt16(1), UInt16(2), UInt16(3)] {
            let body = ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 2], srcPort: port, dstPort: 9,
                               payload: long + [0] + Array("tiny".utf8))
            records.append(Rec(body: body))
        }
        let summary = PcapReader.summarize(image(records: records), maxStrings: 1)
        #expect(summary.asciiStrings.count == 1)
        #expect(summary.asciiStrings[0].count == PcapReader.maxStringLength)
        // 4-character runs never appear.
        #expect(!summary.asciiStrings.contains("tiny"))
        // Packet counting is unaffected by the string ceiling.
        #expect(summary.packetCount == 3 && summary.flows.count == 3)
    }

    // MARK: (c) malformed input

    @Test("Garbage, empty input and short headers never crash and report truncated")
    func garbageIsReportedNotGuessed() {
        var headerThenJunk = Array(image(records: []))          // a well-formed 24-byte global header
        headerThenJunk += Array(repeating: 0xff, count: 8)      // …followed by a nonsense record header
        let cases: [(String, Data)] = [
            ("empty", Data()),
            ("random noise", Data([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99])),
            ("magic prefix only", Data([0xa1, 0xb2, 0xc3, 0xd4, 0x00, 0x02])),
            ("valid header, garbage record header", Data(headerThenJunk)),
            ("all zeros", Data(repeating: 0, count: 200)),
        ]
        for (label, data) in cases {
            let summary = PcapReader.summarize(data)
            #expect(summary.packetCount == 0, "\(label): no invented packets")
            #expect(summary.flows.isEmpty, "\(label)")
            #expect(summary.asciiStrings.isEmpty, "\(label)")
            #expect(summary.truncated, "\(label): unreadable input must be flagged")
            #expect(summary.isEmpty)
        }
    }

    @Test("pcapng is parsed: SHB/IDB/EPB round-trip, both byte orders")
    func pcapngRoundTrip() {
        for bigEndian in [false, true] {
            let ng = pngSection(bigEndian: bigEndian, linkType: 101, packets: [
                pngEPB(bigEndian: bigEndian, interface: 0, seconds: 1_800_000_000, micros: 500_000,
                       body: ipv4TCP(src: [10, 0, 0, 1], dst: [93, 184, 216, 34], srcPort: 51_000,
                                     dstPort: 443, payload: Array("GET /x HTTP/1.1".utf8))),
                pngEPB(bigEndian: bigEndian, interface: 0, seconds: 1_800_000_100, micros: 0,
                       body: ipv4TCP(src: [93, 184, 216, 34], dst: [10, 0, 0, 1], srcPort: 443,
                                     dstPort: 51_000, payload: [])),
            ])
            let summary = PcapReader.summarize(ng)
            let order = bigEndian ? "big" : "little"
            #expect(summary.packetCount == 2, "\(order)-endian section")
            #expect(summary.flows.count == 2, "\(order)-endian section")
            #expect(summary.asciiStrings.contains("GET /x HTTP/1.1"), "\(order)-endian section")
            #expect(!summary.truncated, "\(order)-endian section")
            #expect(summary.firstSeen?.timeIntervalSince1970 == 1_800_000_000.5, "\(order)-endian section")
            #expect(summary.lastSeen?.timeIntervalSince1970 == 1_800_000_100, "\(order)-endian section")
        }
    }

    @Test("pcapng if_tsresol changes the timestamp scale, simple packet blocks count without timestamps")
    func pcapngOptionsAndSimpleBlocks() {
        let body = ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 2], srcPort: 7, dstPort: 80,
                           payload: Array("ping".utf8))
        // if_tsresol = 9: nanosecond ticks.
        let nsSection = pngSection(bigEndian: false, linkType: 101, tsresol: 9, packets: [
            pngEPB(interface: 0, seconds: 1_800_000_000, micros: 0, nanos: 123, ticksNanos: true,
                   body: body),
        ])
        let nanos = PcapReader.summarize(nsSection)
        // Doubles cannot hold epoch+ns exactly; assert the scale, not the last digit.
        #expect(abs((nanos.firstSeen?.timeIntervalSince1970 ?? 0) - 1_800_000_000) < 1e-6)
        #expect(nanos.firstSeen != nil)
        #expect(!nanos.truncated)

        // A simple packet block (original length, then data): counted, but it carries no timestamp.
        let padded = body + [UInt8](repeating: 0, count: (4 - body.count % 4) % 4)
        let spb = pngBlock(bigEndian: false, type: 0x0000_0003, body: le32(UInt32(body.count)) + padded)
        let section = pngSection(bigEndian: false, linkType: 101, packets: []) + spb
        let summary = PcapReader.summarize(section)
        #expect(summary.packetCount == 1)
        #expect(summary.flows.count == 1)
        #expect(summary.firstSeen == nil && !summary.truncated)
    }

    @Test("pcapng corruption is flagged, never invented: bad magic, cut block, unknown interface")
    func pcapngCorruption() {
        // Section header without a byte-order magic.
        let badMagic = pngBlock(bigEndian: false, type: 0x0a0d_0d0a, body: be32(0xdead_beef) + be32(0x0002_0004) + le32(0) + le32(0) + le32(0))
        let cut = PcapReader.summarize(badMagic)
        #expect(cut.packetCount == 0 && cut.truncated && cut.isEmpty)

        // EPB claiming an interface the section never described.
        let orphan = pngSection(bigEndian: false, linkType: 101, packets: [
            pngEPB(interface: 3, seconds: 1, micros: 0, body: [0x45]),
        ])
        #expect(PcapReader.summarize(orphan).truncated)

        // Block total length running past end of file.
        var dangling = pngSection(bigEndian: false, linkType: 101, packets: [])
        dangling += Data(le32(0x0000_0006) + le32(4_000) + le32(0))
        #expect(PcapReader.summarize(dangling).truncated)
    }

    @Test("A record cut by end of file stops the walk and flags truncation")
    func recordCutByEOF() throws {
        let body = ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 2], srcPort: 1, dstPort: 80,
                           payload: Array("hello world".utf8))
        let whole = image(records: [Rec(body: body)])
        // Chop the middle of the only record's body away.
        let cut = Data(Array(whole.prefix(whole.count - 8)))
        let summary = PcapReader.summarize(cut)
        #expect(summary.packetCount == 0)
        #expect(summary.truncated)
        #expect(summary.firstSeen == nil && summary.lastSeen == nil)

        // One complete record followed by a half-written one: the complete one still counts.
        var mixed = Array(whole)
        mixed += be32(1_800_000_010) + be32(0) + be32(400) + be32(400) + Array(body.prefix(4))
        let second = PcapReader.summarize(Data(mixed))
        #expect(second.packetCount == 1)
        #expect(second.truncated)
        #expect(second.flows.count == 1)
    }

    @Test("incl_len below orig_len is reported as a snaplen-truncated record")
    func snaplenTruncationIsCounted() {
        let payload = Array("GET /a HTTP/1.1".utf8)
        let body = ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 2], srcPort: 1234, dstPort: 80, payload: payload)
        // Only the first 40 bytes (headers) were kept by the capture engine.
        let record = Rec(body: Array(body.prefix(40)), incl: 40, orig: UInt32(body.count))
        let summary = PcapReader.summarize(image(records: [record]))
        #expect(summary.droppedOrTruncated == 1)
        #expect(summary.packetCount == 1)
        #expect(!summary.truncated, "the file itself is intact; the capture engine did the cutting")
        #expect(summary.asciiStrings.isEmpty)
        #expect(summary.flows.first?.bytes == body.count, "bytes count wire length, not captured length")
    }

    // MARK: (d) byte order and link types

    @Test("Little-endian (intel-order) pcap is accepted, header fields read swapped")
    func littleEndianCapture() throws {
        let body = ipv4TCP(src: [192, 0, 2, 1], dst: [192, 0, 2, 2], srcPort: 7, dstPort: 443,
                           payload: Array("curl/8.0.1".utf8))
        let summary = PcapReader.summarize(image(magic: 0xd4c3_b2a1, bigEndian: false,
                                                 version: [0x02, 0x00, 0x04, 0x00],
                                                 records: [Rec(seconds: 1_800_000_005, micros: 250_000, body: body)]))
        #expect(summary.packetCount == 1 && !summary.truncated)
        let flowStat = try #require(summary.flows.first)
        #expect(flowStat.src == "192.0.2.1" && flowStat.dstPort == 443 && flowStat.transport == "TCP")
        #expect(abs((summary.firstSeen ?? Date()).timeIntervalSince(Self.t0.addingTimeInterval(5.25))) < 0.001)
        #expect(summary.asciiStrings.contains("curl/8.0.1"))
    }

    @Test("Nanosecond-precision pcap reads its sub-second field as nanoseconds")
    func nanosecondTimestamps() throws {
        let body = ipv4TCP(src: [172, 16, 0, 9], dst: [172, 16, 0, 8], srcPort: 1, dstPort: 2,
                           payload: Array("nanorun".utf8))
        let bigEndianFile = PcapReader.summarize(image(magic: 0xa1b2_3c4d, bigEndian: true,
                                                       records: [Rec(micros: 250_000_000, body: body)]))
        let littleEndianFile = PcapReader.summarize(image(magic: 0x4d3c_b2a1, bigEndian: false,
                                                          version: [0x4d, 0x3c, 0xb2, 0xa1],
                                                          records: [Rec(micros: 250_000_000, body: body)]))
        for (label, summary) in [("motorola", bigEndianFile), ("intel", littleEndianFile)] {
            let stamp = try #require(summary.firstSeen)
            // 250 000 000 is a quarter of a second here, not a quarter of a millennium.
            #expect(abs(stamp.timeIntervalSince(Self.t0.addingTimeInterval(0.25))) < 0.000_001,
                    "\(label): a nanosecond file's sub-second field is nanoseconds")
            #expect(summary.packetCount == 1 && !summary.truncated, "\(label): record read whole")
        }
    }

    @Test("Historical DLT_RAW numbers are treated as raw IP; the flow list honours maxFlows")
    func rawVariantsAndFlowCap() throws {
        let bodies = [
            ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 2], srcPort: 1, dstPort: 80, payload: Array("busiest".utf8)),
            ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 3], srcPort: 1, dstPort: 80, payload: Array("second".utf8)),
            ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 4], srcPort: 1, dstPort: 80, payload: Array("third".utf8)),
        ]
        var records = [Rec(body: bodies[0]), Rec(body: bodies[1]), Rec(body: bodies[2])]
        records.append(Rec(body: bodies[0]))                     // the first 5-tuple is the busiest

        for linkType in [UInt32(12), 14, 228] {
            let summary = PcapReader.summarize(image(linkType: linkType, records: records), maxFlows: 2)
            #expect(!summary.truncated, Comment(rawValue: "link type \(linkType) is raw IP"))
            #expect(summary.packetCount == 4)
            #expect(summary.flows.count == 2, Comment(rawValue: "link type \(linkType) flow cap"))
            // Deterministic: busiest first, then by 5-tuple.
            #expect(summary.flows[0].dst == "10.0.0.2" && summary.flows[0].packets == 2,
                    Comment(rawValue: "link type \(linkType) busiest flow"))
            #expect(summary.flows[1].dst == "10.0.0.3", Comment(rawValue: "link type \(linkType) second flow"))
        }
    }

    @Test("Link type 1 (Ethernet) parses the IP header at offset 14, VLAN tags included")
    func ethernetLinkType() throws {
        let body = ipv4TCP(src: [10, 1, 2, 3], dst: [10, 4, 5, 6], srcPort: 5555, dstPort: 22,
                           payload: Array("SSH-2.0-OpenSSH_9.6".utf8))
        let plain = PcapReader.summarize(image(linkType: 1, records: [Rec(body: ethernet(body))]))
        let flowStat = try #require(plain.flows.first)
        #expect(flowStat.src == "10.1.2.3" && flowStat.dstPort == 22 && plain.asciiStrings.contains("SSH-2.0-OpenSSH_9.6"))

        var tagged: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
        tagged += be16(0x8100) + be16(0x002a) + be16(0x0800)      // one 802.1Q tag
        tagged += body
        let taggedSummary = PcapReader.summarize(image(linkType: 1, records: [Rec(body: tagged)]))
        #expect(taggedSummary.flows.first?.dst == "10.4.5.6")

        // A frame with no IP at offset 14 yields no flow but is still a counted packet.
        let arp = image(linkType: 1, records: [Rec(body: ethernet([0, 0, 0, 0], etherType: 0x0806))])
        let arpSummary = PcapReader.summarize(arp)
        #expect(arpSummary.packetCount == 1 && arpSummary.flows.isEmpty && !arpSummary.truncated)
    }

    @Test("An unsupported link type counts records but invents no flows")
    func unsupportedLinkType() {
        let body = ipv4TCP(src: [10, 0, 0, 1], dst: [10, 0, 0, 2], srcPort: 1, dstPort: 80,
                           payload: Array("linux-sll-cookie".utf8))
        let summary = PcapReader.summarize(image(linkType: 113, records: [Rec(body: body)]))
        #expect(summary.packetCount == 1)
        #expect(summary.truncated)
        #expect(summary.flows.isEmpty && summary.asciiStrings.isEmpty)
    }

    // MARK: digest

    @Test("The digest is deterministic, compact and states what it cannot see")
    func digestText() throws {
        let outbound = ipv4TCP(src: [198, 51, 100, 7], dst: [93, 184, 216, 34], srcPort: 51_234, dstPort: 80,
                               payload: Array("GET /index.html HTTP/1.1\r\n".utf8))
        let reply = ipv4TCP(src: [93, 184, 216, 34], dst: [198, 51, 100, 7], srcPort: 80, dstPort: 51_234,
                            payload: Array("HTTP/1.1 200 OK".utf8))
        let records = [Rec(body: outbound), Rec(seconds: 1_800_000_060, body: reply)]
        let summary = PcapReader.summarize(image(records: records))
        let digest = PcapReader.digestText(summary)

        #expect(digest == PcapReader.digestText(summary), "same input, same prompt text")
        #expect(digest.hasPrefix("2 packets, span 1 min ("))
        #expect(digest.contains("198.51.100.7:51234 -> 93.184.216.34:80 TCP 1 pkt / "
            + "\(Formatting.bytes(UInt64(outbound.count)))"))
        #expect(digest.contains("Payload strings:"))
        #expect(digest.contains("\"GET /index.html HTTP/1.1\""))
        // Direction-preserving: the reply is a separate line, so both 5-tuples appear.
        #expect(digest.contains("93.184.216.34:80 -> 198.51.100.7:51234 TCP 1 pkt"))

        let empty = PcapReader.digestText(PcapReader.summarize(Data([0x00, 0x01, 0x02])))
        #expect(empty.contains("0 packets, no timestamps [file not read to the end]"))
        #expect(empty.contains("Nothing readable"))

        // A tiny limit keeps the output inside the budget and says so.
        let capped = PcapReader.digestText(summary, limit: 40)
        #expect(capped.count <= 40)
        let midCapped = PcapReader.digestText(summary, limit: 90)
        #expect(midCapped.count <= 90)
        #expect(midCapped.contains("digest cut at 90 characters") || midCapped.count == 90)
    }
}

// MARK: - Test-side pcapng construction

private func le16(_ value: UInt16) -> [UInt8] { Array(be16(value).reversed()) }

/// A complete pcapng block: type, total length, body, total length repeated.
private func pngBlock(bigEndian: Bool, type: UInt32, body: [UInt8]) -> Data {
    func word(_ value: UInt32) -> [UInt8] { bigEndian ? be32(value) : le32(value) }
    let total = UInt32(body.count + 12)
    return Data(word(type) + word(total) + body + word(total))
}

/// One section: SHB + IDB + the given packet blocks, in the declared byte order.
private func pngSection(bigEndian: Bool, linkType: UInt16, tsresol: UInt16? = nil,
                        packets: [Data]) -> Data {
    func word(_ value: UInt32) -> [UInt8] { bigEndian ? be32(value) : le32(value) }
    func half(_ value: UInt16) -> [UInt8] { bigEndian ? be16(value) : le16(value) }

    // Section header: byte-order magic, version 1.0, unspecified (-1) section length.
    let magic: [UInt8] = bigEndian ? be32(0x1a2b_3c4d) : be32(0x4d3c_2b1a)
    var idbBody = half(linkType) + half(0) + word(262_144)
    if let tsresol {                       // if_tsresol option: code 9, one value byte, padded to 4
        idbBody += half(9) + half(1) + [UInt8(tsresol & 0xff), 0, 0, 0]
    }
    var out = pngBlock(bigEndian: bigEndian, type: 0x0a0d_0d0a,
                       body: magic + half(1) + half(0) + word(0xffff_ffff) + word(0xffff_ffff))
    out.append(pngBlock(bigEndian: bigEndian, type: 0x0000_0001, body: idbBody))
    for packet in packets { out.append(packet) }
    return out
}

/// An enhanced packet block; ticks are absolute since the epoch in the interface's tsresol units.
private func pngEPB(bigEndian: Bool = false, interface: UInt32, seconds: UInt64, micros: UInt32 = 0,
                    nanos: UInt64 = 0, ticksNanos: Bool = false, body: [UInt8]) -> Data {
    func word(_ value: UInt32) -> [UInt8] { bigEndian ? be32(value) : le32(value) }
    let ticks = ticksNanos ? seconds * 1_000_000_000 + nanos : seconds * 1_000_000 + UInt64(micros)
    return pngBlock(bigEndian: bigEndian, type: 0x0000_0006,
                    body: word(interface) + word(UInt32(ticks >> 32)) + word(UInt32(ticks & 0xffff_ffff))
                        + word(UInt32(body.count)) + word(UInt32(body.count)) + body)
}
