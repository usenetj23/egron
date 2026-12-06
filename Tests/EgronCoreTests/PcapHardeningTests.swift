import Foundation
import Testing
@testable import EgronCore

// MARK: - Capture construction

private func hb32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)] }
private func hb16(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }

/// A big-endian classic pcap with one record per packet, one second apart.
private func classic(linkType: UInt32 = 101, packets: [[UInt8]]) -> Data {
    var out: [UInt8] = hb32(0xa1b2_c3d4) + [0, 2, 0, 4] + hb32(0) + hb32(0) + hb32(262_144) + hb32(linkType)
    for (i, p) in packets.enumerated() {
        out += hb32(1_800_000_000 + UInt32(i)) + hb32(0) + hb32(UInt32(p.count)) + hb32(UInt32(p.count)) + p
    }
    return Data(out)
}

private func ipv4(_ proto: UInt8, _ src: [UInt8], _ dst: [UInt8], _ payload: [UInt8]) -> [UInt8] {
    [0x45, 0] + hb16(UInt16(20 + payload.count)) + hb16(0) + hb16(0x4000) + [64, proto] + hb16(0) + src + dst + payload
}

private func tcp(_ sp: UInt16, _ dp: UInt16, _ payload: [UInt8]) -> [UInt8] {
    hb16(sp) + hb16(dp) + hb32(1) + hb32(1) + [0x50, 0x18] + hb16(65_535) + hb16(0) + hb16(0) + payload
}

private func udp(_ sp: UInt16, _ dp: UInt16, _ payload: [UInt8]) -> [UInt8] {
    hb16(sp) + hb16(dp) + hb16(UInt16(8 + payload.count)) + hb16(0) + payload
}

/// A big-endian pcapng block with matching leading and trailing lengths.
private func block(_ type: UInt32, _ body: [UInt8]) -> [UInt8] {
    let total = UInt32(body.count + 12)
    return hb32(type) + hb32(total) + body + hb32(total)
}

private let sectionHeader = block(0x0a0d_0d0a, hb32(0x1a2b_3c4d) + hb16(1) + hb16(0) + hb32(0xffff_ffff) + hb32(0xffff_ffff))

private func interface(_ linkType: UInt16) -> [UInt8] { block(1, hb16(linkType) + hb16(0) + hb32(262_144)) }

private func padded(_ packet: [UInt8]) -> [UInt8] { packet + [UInt8](repeating: 0, count: (4 - packet.count % 4) % 4) }

private func enhanced(_ iface: UInt32, _ packet: [UInt8]) -> [UInt8] {
    block(6, hb32(iface) + hb32(0) + hb32(1_000_000) + hb32(UInt32(packet.count)) + hb32(UInt32(packet.count))
          + padded(packet))
}

private func simple(_ packet: [UInt8]) -> [UInt8] { block(3, hb32(UInt32(packet.count)) + padded(packet)) }

private let client: [UInt8] = [192, 168, 1, 10]
private let server: [UInt8] = [93, 184, 216, 34]

/// Deterministic bytes with ciphertext-like entropy.
private func noise(_ n: Int, seed: UInt32 = 0x1234_5678) -> [UInt8] {
    var x = seed
    return (0 ..< n).map { _ in x = x &* 1_664_525 &+ 1_013_904_223; return UInt8(x >> 24) }
}

private let httpRequest = ipv4(6, client, server, tcp(50_000, 80, Array("GET /index.html HTTP/1.1\r\n".utf8)))

@Suite("Packet rules on a capture file") struct PacketRulesOnCaptureTests {
    @Test func matchesComeFromTheFileAndReachTheDigest() {
        let rules = PacketRuleSet(text: #"alert tcp any any -> any 80 (msg:"index fetched"; content:"GET /index"; sid:7;)"#)
        let analysis = CaptureAnalysis(data: classic(packets: [httpRequest]), rules: rules)
        #expect(analysis.ruleMatches.map(\.destination) == ["93.184.216.34:80"])
        #expect(analysis.digest.contains("index fetched (sid 7"))
        #expect(CaptureAnalysis(data: classic(packets: [httpRequest])).ruleMatches.isEmpty)
    }
}

@Suite("PCAP hardening")
struct PcapHardeningTests {
    // MARK: Short packet blocks

    @Test("A 12-byte simple packet block at end of file is reported, not read past")
    func readerShortSimpleBlock() async {
        await #expect(processExitsWith: .success) {
            let summary = PcapReader.summarize(Data(sectionHeader + interface(101) + block(3, [])))
            guard summary.truncated, summary.packetCount == 0 else { exit(1) }
        }
    }

    @Test("A 12-byte enhanced packet block for interface 0 at end of file is reported, not read past")
    func readerShortEnhancedBlock() async {
        await #expect(processExitsWith: .success) {
            let summary = PcapReader.summarize(Data(sectionHeader + interface(101) + hb32(6) + hb32(12) + hb32(0)))
            guard summary.truncated, summary.packetCount == 0 else { exit(1) }
        }
    }

    @Test("The signal walk survives short simple and enhanced packet blocks")
    func signalsShortBlocks() async {
        await #expect(processExitsWith: .success) {
            let spb = PcapSignals.scan(Data(sectionHeader + interface(101) + block(3, [])))
            let epb = PcapSignals.scan(Data(sectionHeader + interface(101) + hb32(6) + hb32(12) + hb32(0)))
            guard spb.truncated, epb.truncated else { exit(1) }
        }
    }

    @Test("A simple packet block holds the original length, then the data")
    func simpleBlockLayout() {
        let bytes = Data(sectionHeader + interface(101) + simple(httpRequest))
        let summary = PcapReader.summarize(bytes)
        #expect(summary.packetCount == 1 && !summary.truncated)
        #expect(summary.flows.first?.dstPort == 80)
        var ports: [UInt16] = []
        let stats = PcapSignals.packets(bytes) { ports.append($0.dstPort) }
        #expect(ports == [80] && !stats.truncated)
    }

    // MARK: Link types

    @Test("A packet on an undecodable interface does not end the pcapng walk")
    func walkContinuesPastUnknownInterface() {
        let bytes = Data(sectionHeader + interface(113) + interface(101)
                         + enhanced(0, [0, 0, 0, 0] + httpRequest) + enhanced(1, httpRequest) + enhanced(1, httpRequest))
        let summary = PcapReader.summarize(bytes)
        #expect(summary.packetCount == 3)
        #expect(summary.flows.first?.packets == 2)
        #expect(summary.truncated)
        var seen = 0
        let stats = PcapSignals.packets(bytes) { _ in seen += 1 }
        #expect(seen == 2 && stats.packetCount == 3 && stats.truncated)
    }

    @Test("DLT_NULL and DLT_LOOP frames decode after their 4-byte family word")
    func nullAndLoopLinkTypes() {
        let little = [2, 0, 0, 0] + httpRequest
        let ng = Data(sectionHeader + interface(0) + enhanced(0, little))
        #expect(PcapReader.summarize(ng).flows.first?.dstPort == 80)
        #expect(!PcapReader.summarize(ng).truncated)

        let loop = classic(linkType: 108, packets: [hb32(2) + httpRequest])
        #expect(PcapReader.summarize(loop).flows.first?.dstPort == 80)
        var ports: [UInt16] = []
        _ = PcapSignals.packets(loop) { ports.append($0.dstPort) }
        #expect(ports == [80])
    }

    @Test("An MPLS label stack is walked to its bottom-of-stack entry")
    func mplsLabelStack() {
        let mac: [UInt8] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
        // Two labels; only the second sets the bottom-of-stack bit. Reading an ethertype out of
        // the first label would stop after it and land on the second label instead of the IP header.
        let outer: [UInt8] = [0x00, 0x01, 0x00, 0x40]
        let inner: [UInt8] = [0x00, 0x02, 0x01, 0x40]
        let frame = mac + hb16(0x8847) + outer + inner + httpRequest
        let data = classic(linkType: 1, packets: [frame])
        let flow = PcapReader.summarize(data).flows.first
        #expect(flow?.dst == "93.184.216.34" && flow?.dstPort == 80)
        var ports: [UInt16] = []
        _ = PcapSignals.packets(data) { ports.append($0.dstPort) }
        #expect(ports == [80])
    }

    // MARK: Payload signals

    @Test("TLS ChangeCipherSpec and application-data records raise no cleartext signals")
    func encryptedRecordsAreNotCleartext() {
        let ccs: [UInt8] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01]
        let appData: [UInt8] = [0x17, 0x03, 0x03] + hb16(200) + noise(200)
        let report = PcapSignals.scan(classic(packets: [ipv4(6, client, server, tcp(50_000, 443, ccs)),
                                                       ipv4(6, client, server, tcp(50_001, 443, appData))]))
        #expect(report.signals.isEmpty, "\(report.signals.map(\.detail))")
    }

    @Test("Only the first payload of each flow direction is judged as cleartext")
    func continuationSegmentsAreNotJudged() {
        let hello: [UInt8] = [0x16, 0x03, 0x01] + hb16(1_500) + noise(100)     // a record longer than its segment
        let rest = noise(200, seed: 7)
        let report = PcapSignals.scan(classic(packets: [ipv4(6, client, server, tcp(50_000, 443, hello)),
                                                       ipv4(6, client, server, tcp(50_000, 443, rest))]))
        #expect(report.signals.isEmpty, "\(report.signals.map(\.detail))")

        // A new flow's first payload is still judged.
        let fresh = PcapSignals.scan(classic(packets: [ipv4(6, client, server, tcp(50_002, 9_000, rest))]))
        #expect(fresh.signals.contains { $0.kind == .highEntropy })
    }

    @Test("DNS answers and HTTP responses sent to an ephemeral port are not protocol mismatches")
    func repliesAreNotMismatches() {
        let dnsAnswer: [UInt8] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
                                  7] + Array("example".utf8) + [3] + Array("com".utf8) + [0, 0, 1, 0, 1]
        let http = Array("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)
        let banner = Array("SSH-2.0-OpenSSH_9.6\r\n".utf8)
        let report = PcapSignals.scan(classic(packets: [ipv4(17, server, client, udp(53, 53_001, dnsAnswer)),
                                                       ipv4(6, server, client, tcp(80, 51_002, http)),
                                                       ipv4(6, server, client, tcp(22, 51_003, banner))]))
        #expect(report.signals.filter { $0.kind == .protocolMismatch }.isEmpty, "\(report.signals.map(\.detail))")

        // The same magic sent *to* an unexpected port is still a mismatch.
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 9_000, srcPort: 51_000,
                                                   head: Array("GET / HTTP/1.1".utf8)) != nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 2_222, srcPort: 51_000,
                                                   head: banner) != nil)
    }

    @Test("Fat ICMPv6 echoes trip the tunnel rule like ICMPv4 ones")
    func icmpv6Tunnel() {
        let src: [UInt8] = [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [1]
        let dst: [UInt8] = [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [2]
        let icmp: [UInt8] = [128, 0] + hb16(0) + hb16(7) + hb16(1) + [UInt8](repeating: 0x41, count: 64)
        let packet: [UInt8] = [0x60, 0, 0, 0] + hb16(UInt16(icmp.count)) + [58, 64] + src + dst + icmp
        let hits = PcapSignals.scan(classic(packets: [packet, packet, packet])).signals.filter { $0.kind == .icmpTunnel }
        #expect(hits.count == 1)
        #expect(hits.first?.transport == "ICMPv6")
    }

    // MARK: Writer

    @Test("ICMP over IPv6 is written with next header 58")
    func writerICMPv6() {
        let app = AppIdentity(name: "Writer", path: "/usr/bin/writer", signing: CodeSigning(kind: .unsigned))
        let verdict = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
        func image(_ ip: String) -> [UInt8] {
            let connection = Connection(app: app, endpoint: Endpoint(host: nil, ip: ip, port: 0, transport: .icmp),
                                        firstSeen: Date(timeIntervalSince1970: 1_800_000_000), lastSeen: nil,
                                        verdict: verdict)
            return [UInt8](PcapWriter.data(connections: [connection]))
        }
        let v6 = image("2001:db8::2")
        #expect(v6.count >= 24 + 16 + 40 && v6[24 + 16 + 6] == 58)
        let v4 = image("198.51.100.7")
        #expect(v4.count >= 24 + 16 + 20 && v4[24 + 16 + 9] == 1)
    }

    // MARK: Live capture command

    @Test("The live capture drops to the user before writing and never runs chmod")
    func liveCaptureCommand() throws {
        let spec = CaptureSpec(hosts: .init(values: "203.0.113.9"), ports: .init(values: "443"))
        let shell = try LiveCapture.shellCommand(spec: spec, path: "/Users/ana/Desk top/it's.pcap", user: "ana", stopFile: "/tmp/stop")
        #expect(shell.contains("-Z 'ana'"))
        #expect(!shell.contains("chmod"))
        #expect(shell.contains("-w '/Users/ana/Desk top/it'\\''s.pcap'"))
        #expect(shell.contains("'(host 203.0.113.9) and (port 443)'"))
        #expect(shell.contains("[ $n -lt \(LiveCapture.durationSeconds) ]"))
        #expect(shell.hasSuffix("wait $pid"))

        let script = LiveCapture.appleScript(running: shell)
        #expect(script.hasPrefix("do shell script \"") && script.hasSuffix("\" with administrator privileges"))
        #expect(script.contains("it'\\\\''s.pcap"))
    }

    @Test("Unsafe user names and non-addresses are refused")
    func liveCaptureValidation() {
        #expect(LiveCapture.isValidUserName("ana.maria_2-x"))
        for bad in ["", "-x", "a b", "a'b", "a;b", "a$(id)", "\u{0105}na"] {
            #expect(!LiveCapture.isValidUserName(bad), "\(bad)")
        }
        #expect(throws: LiveCapture.CommandError.invalidUserName) {
            try LiveCapture.shellCommand(spec: CaptureSpec(), path: "/tmp/x.pcap", user: "a'b", stopFile: "/tmp/stop")
        }
        #expect(throws: CaptureSpec.Invalid.self) {
            try LiveCapture.shellCommand(spec: CaptureSpec(hosts: .init(values: "203.0.113.9' ; id")), path: "/tmp/x.pcap",
                                         user: "ana", stopFile: "/tmp/stop")
        }
    }

    @Test("Success needs a zero exit status and a file; an old file is removed before launch")
    func liveCaptureOutcome() throws {
        #expect(LiveCapture.succeeded(status: 0, fileExists: true))
        #expect(!LiveCapture.succeeded(status: 1, fileExists: true))
        #expect(!LiveCapture.succeeded(status: 0, fileExists: false))

        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("egron-capture-\(UUID().uuidString).pcap")
        try Data([1, 2, 3]).write(to: url)
        try LiveCapture.prepareOutput(at: url)
        #expect(!FileManager.default.fileExists(atPath: url.path))
        try LiveCapture.prepareOutput(at: url)                     // nothing there: still fine
    }
}

@Suite("Capture analyzer") struct CaptureAnalyzerTests {
    private func hello(_ text: String) -> [UInt8] { Array(text.utf8) }
    private let back: [UInt8] = ipv4(6, server, client, tcp(80, 50_000, Array("HTTP/1.1 200 OK\r\n\r\n".utf8)))
    private let request = ipv4(6, client, server, tcp(50_000, 80, Array("GET /a HTTP/1.1\r\nHost: site.example\r\n\r\n".utf8)))

    @Test func bothDirectionsAreOneSessionWithItsHost() throws {
        let analysis = CaptureAnalysis(data: classic(packets: [request, back]))
        let session = try #require(analysis.conversations.sessions.first)
        #expect(analysis.conversations.sessions.count == 1)
        #expect(session.kind == .http && session.host == "site.example" && session.summary == "GET /a HTTP/1.1")
        #expect(session.client == "192.168.1.10:50000" && session.server == "93.184.216.34:80")
        #expect(session.packetCount == 2 && session.bytesSent == request.count && session.bytesReceived == back.count)
        #expect(analysis.frame(session.packets[0]) == request)
        #expect(analysis.conversations.timeline.map(\.bytes).reduce(0, +) == request.count + back.count)
    }

    @Test func aReplySeenFirstStillNamesTheClientCorrectly() throws {
        let session = try #require(CaptureSessions(data: classic(packets: [back])).sessions.first)
        #expect(session.clientPort == 50_000 && session.serverPort == 80)
    }

    @Test func theDecoderShowsEveryLayerAndTheBytes() {
        let layers = PacketDecoder.layers(of: request, linkType: 101)
        #expect(layers.map(\.name) == ["Internet Protocol v4", "Transmission Control Protocol", "Hypertext Transfer Protocol"])
        #expect(layers[0].fields.first?.value == "192.168.1.10")
        #expect(PacketDecoder.hex(Array("AB".utf8)) == ["0000  41 42" + String(repeating: " ", count: 44) + "AB"])
    }

    @Test func aCutRecordNeverCrashesTheDecoder() {
        for length in 0 ... request.count { _ = PacketDecoder.layers(of: Array(request.prefix(length)), linkType: 101) }
        for length in 0 ... 30 { _ = PacketDecoder.layers(of: Array(request.prefix(length)), linkType: 1) }
    }

    @Test func adviceNamesUnencryptedTrafficAndOffersABlock() throws {
        let advice = CaptureAnalysis(data: classic(packets: [request, back])).advice
        let first = try #require(advice.first)
        #expect(first.title == "Unencrypted HTTP to site.example" && first.suggestsBlock && first.port == 80)
    }

    @Test func everyBuiltInRuleLoads() {
        let set = PacketRuleSet(text: PacketRuleCatalog.text(enabled: Set(PacketRuleCatalog.all.map(\.sid))))
        #expect(set.skipped.isEmpty, "\(set.skipped)")
        #expect(set.rules.count == PacketRuleCatalog.all.count)
        #expect(Set(PacketRuleCatalog.all.map(\.sid)).count == PacketRuleCatalog.all.count)
    }
}
