import Foundation
import Testing
@testable import EgronCore

/// Coverage for the detectors ported from Wiretap's Python backend: `dga.py`,
/// `iforest.py`, `classifier/traffic.py` and the pcap writer that exports flow metadata.
private func flow(host: String?, ip: String, port: UInt16, transport: TransportProtocol = .tcp,
                  direction: TrafficDirection = .outgoing, first: Date, last: Date? = nil) -> Connection {
    let app = AppIdentity(name: "Testbed", path: "/usr/bin/testbed", signing: CodeSigning(kind: .unsigned))
    let verdict = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
    return Connection(app: app, endpoint: Endpoint(host: host, ip: ip, port: port, transport: transport),
                      direction: direction, bytesSent: 1_200, bytesReceived: 4_800,
                      firstSeen: first, lastSeen: last, verdict: verdict)
}

/// Big-endian reader for the pcap assertions — deliberately dumb, so a byte-order slip in
/// the writer shows up as a wrong number rather than a matching mistake.
private func be32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
    (UInt32(bytes[offset]) << 24) | (UInt32(bytes[offset + 1]) << 16)
        | (UInt32(bytes[offset + 2]) << 8) | UInt32(bytes[offset + 3])
}

private func be16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
    (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
}

@Suite("Ported Wiretap detectors")
struct PortedDetectorsTests {
    // MARK: - DGA (dga.py)

    @Test("A consonant-soup label flags; real services stay quiet")
    func dgaFlagsGeneratedLabels() throws {
        // 10 unrepeated consonants: log2 10 = 3.32 bits/char, just under the plain entropy
        // threshold, which is exactly why the unrepeating-shape rule exists.
        let report = try #require(DGADetector.score(host: "xkqzrtvplm.example.com"))
        #expect(report.label == "xkqzrtvplm")
        #expect(report.domain == "xkqzrtvplm.example.com")
        #expect(abs(report.entropy - 3.32) < 0.005)
        #expect(report.reasons.contains("almost no vowels"))
        #expect(report.reasons.contains("10-consonant run"))
        #expect(report.reasons.first?.hasPrefix("entropy ") == true)

        // Mixed alnum noise over the plain entropy bar, with the digit reason attached.
        let mixed = try #require(DGADetector.score(host: "xj3kq9zwt7v5p4mqr9hb.demo.co.uk"))
        #expect(mixed.label == "xj3kq9zwt7v5p4mqr9hb")
        #expect(mixed.entropy > 4.0)
        #expect(mixed.reasons.contains("digit-heavy"))
        #expect(mixed.reasons.contains("deeply nested"))
    }

    @Test("Human-chosen domains, CDN buckets and IP literals are never flagged")
    func dgaIgnoresLegitimateHosts() {
        #expect(DGADetector.score(host: "duckduckgo.com") == nil)
        #expect(DGADetector.score(host: "www.google.com") == nil)
        #expect(DGADetector.score(host: "s3.us-east-2.amazonaws.com") == nil)
        // The provider-generated left label under a known-good parent is skipped.
        #expect(DGADetector.score(host: "d32r2k7x9pqab.cloudfront.net") == nil)
        // Long but human-chosen labels sit under every entropy floor.
        #expect(DGADetector.score(host: "www.googletagmanager.com") == nil)
        #expect(DGADetector.score(host: "settings-win.data.microsoft.com") == nil)
        #expect(DGADetector.score(host: "app-measurement.com") == nil)
        #expect(DGADetector.score(host: "d1254479a.g.akamaized.net") == nil)
        #expect(DGADetector.score(host: "203.0.113.24") == nil)
        #expect(DGADetector.score(host: "example") == nil)
        #expect(DGADetector.score(host: "") == nil)
    }

    // MARK: - Isolation forest (iforest.py)

    @Test("The forest isolates the outlier of a dense cluster")
    func isolationForestScoresOutlierHighest() {
        // A dense 3-D cluster, plus one flow summary far outside it. The anomaly has to be
        // part of the training window: thresholds are drawn between the min and max the
        // forest has actually seen, which is what lets a real outlier isolate in one split.
        var rows: [[Double]] = (0 ..< 60).map { i in
            [Double(i % 10) / 10.0, Double(i % 6) / 6.0, 7.0]   // column 2 is constant on purpose
        }
        let outlier: [Double] = [100.0, 200.0, 7.0]
        rows.append(outlier)

        var forest = IsolationForest()
        #expect(forest.fit(rows) == 64)
        #expect(forest.isFitted)

        let cluster = rows.dropLast().map { forest.score($0) }
        let outlierScore = forest.score(outlier)
        #expect(outlierScore > (cluster.max() ?? 0))
        #expect(outlierScore > 0.75)
        #expect(cluster.min() ?? 1 > 0)          // non-zero: real points still have a path
        #expect(cluster.allSatisfy { $0 >= 0 && $0 <= 1 })
    }

    @Test("Fitting is deterministic per seed, and refuses thin windows")
    func isolationForestIsDeterministic() {
        let rows: [[Double]] = (0 ..< 40).map { i in [Double(i), Double(i * 3) / 7, 1] }
        let query: [Double] = [13.5, 2.1, 1.0]

        var first = IsolationForest(nTrees: 16, subsample: 32)
        var second = IsolationForest(nTrees: 16, subsample: 32)
        #expect(first.fit(rows) == second.fit(rows))
        #expect(first.score(query) == second.score(query))

        var thin = IsolationForest()
        #expect(thin.fit(Array(rows.prefix(8))) == 0)
        #expect(!thin.isFitted)
        #expect(thin.score(query) == 0)
        // Garbage in, "not scored" out: a NaN vector must not wander down a tree.
        #expect(first.score([.nan, 1, 1]) == 0)
        #expect(first.score([1]) == 0)
    }

    // MARK: - Traffic classifier (traffic.py)

    @Test("Trackers win over CDNs, suffix matching is registrable, ports break ties")
    func trafficClassifierPriorities() {
        let tracker = TrafficClassifier.classify(host: "ads.doubleclick.net", ip: "172.217.16.206", port: 443, transport: .tcp)
        #expect(tracker.category == .tracking)
        #expect(tracker.risk == .medium)
        #expect(tracker.hexColor == "#f59e0b")
        #expect(tracker.label == "HTTPS")
        #expect(TrafficCategory.tracking.rawValue == "tracking")

        let cdn = TrafficClassifier.classify(host: "cdn.jsdelivr.net", ip: "104.16.95.23", port: 443, transport: .tcp)
        #expect(cdn.category == .cdn)
        #expect(cdn.hexColor == "#6366f1")
        #expect(TrafficClassifier.classify(host: "api.cloudflare.com", ip: "104.16.0.1", port: 8443, transport: .tcp).category == .cdn)

        // Registrable SUFFIX matching: a look-alike prefix must not match.
        let lookalike = TrafficClassifier.classify(host: "notdoubleclick.net", ip: "203.0.113.5", port: 443, transport: .tcp)
        #expect(lookalike.category == .safe)
        #expect(lookalike.hexColor == "#22c55e")

        // Port-only paths.
        let dns = TrafficClassifier.classify(host: nil, ip: "1.1.1.1", port: 53, transport: .udp)
        #expect(dns.label == "DNS")
        #expect(dns.category == .dns)
        #expect(dns.hexColor == "#38bdf8")
        #expect(TrafficClassifier.classify(host: nil, ip: "203.0.113.9", port: 22, transport: .tcp).category == .admin)
        let quic = TrafficClassifier.classify(host: nil, ip: "140.82.113.25", port: 443, transport: .udp)
        #expect(quic.label == "QUIC/HTTP3")
        let odd = TrafficClassifier.classify(host: "svc.internal", ip: "10.0.0.4", port: 40123, transport: .tcp)
        #expect(odd.category == .unknown)
        #expect(odd.hexColor == "#94a3b8")
        #expect(odd.label == "TCP")
        #expect(TrafficClassifier.classify(host: nil, ip: "10.0.0.4", port: 8443, transport: .tcp).label == "HTTPS-ALT")
        #expect(TrafficClassifier.classify(host: "example.com", ip: "93.184.216.34", port: 80, transport: .tcp).hexColor == "#84cc16")
    }

    // MARK: - pcap writer

    @Test("pcap output is a big-endian pcap whose records match the flow timestamps")
    func pcapWriterEncodesFlowMetadata() throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let https = flow(host: "mirror.example.org", ip: "203.0.113.24", port: 443, first: t0)
        let beacon = flow(host: "c2.example", ip: "198.51.100.9", port: 8443,
                          first: t0.addingTimeInterval(60), last: t0.addingTimeInterval(600))
        let dns = flow(host: nil, ip: "1.1.1.1", port: 53, transport: .udp, first: t0.addingTimeInterval(0.5))
        let unparsable = flow(host: nil, ip: "not-an-address", port: 443, first: t0)

        let data = PcapWriter.data(connections: [https, beacon, dns, unparsable])
        let bytes = Array(data)

        #expect(Array(bytes[0 ..< 4]) == [0xa1, 0xb2, 0xc3, 0xd4])                   // magic, network order
        #expect(Array(bytes[4 ..< 8]) == [0x00, 0x02, 0x00, 0x04])                   // pcap 2.4
        #expect(be32(bytes, 16) == 262_144)                                         // snaplen
        #expect(be32(bytes, 20) == 101)                                             // DLT_RAW

        // https 1 packet (40 B) + beacon 2 packets (firstSeen, lastSeen) + dns 1 packet (28 B);
        // the unparsable endpoint contributes nothing.
        let packets = 4
        let packetBytes = 40 + 40 + 40 + 28
        #expect(data.count == 24 + packets * 16 + packetBytes)

        var offset = 24
        var records: [(UInt32, UInt32, UInt32)] = []
        var images: [[UInt8]] = []
        for _ in 0 ..< packets {
            let seconds = be32(bytes, offset), micros = be32(bytes, offset + 4), length = be32(bytes, offset + 8)
            #expect(length == be32(bytes, offset + 12))                             // incl_len == orig_len
            records.append((seconds, micros, length))
            images.append(Array(bytes[(offset + 16) ..< (offset + 16 + Int(length))]))
            offset += 16 + Int(length)
        }
        #expect(offset == data.count)
        #expect(records.map(\.0) == [1_800_000_000, 1_800_000_000, 1_800_000_060, 1_800_000_600])
        #expect(records[1].1 == 500_000)                                            // 0.5 s → microseconds
        #expect(records.map(\.2) == [40, 28, 40, 40])                               // sorted by timestamp

        let firstImage = try #require(images.first)
        #expect(firstImage[0] == 0x45)                                              // IPv4, no options
        #expect(be16(firstImage, 2) == 40)                                          // total length
        #expect(firstImage[9] == 6)                                                 // TCP
        #expect(Array(firstImage[12 ..< 16]) == [127, 0, 0, 1])                     // local side
        #expect(Array(firstImage[16 ..< 20]) == [203, 0, 113, 24])                  // real peer
        #expect(be16(firstImage, 22) == 443)                                        // real port
        #expect(PcapWriter.internetChecksum(firstImage[0 ..< 20]) == 0)             // checksum verifies
        #expect(PcapWriter.headerBytes(for: dns, remote: try #require(IPAddress("1.1.1.1"))).count == 28)

        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("egron-pcap-\(UUID().uuidString)", isDirectory: false)
            .appendingPathExtension("pcap")
        try PcapWriter.write(connections: [https, beacon, dns, unparsable], to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(try Data(contentsOf: url) == data)
    }

    @Test("IPv6 flows get an IPv6 pseudo-packet, ICMP gets an IP header only")
    func pcapWriterHandlesOtherFamilies() throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let v6 = flow(host: "v6.example", ip: "2001:db8::42", port: 443, first: t0)
        let ping = flow(host: nil, ip: "203.0.113.7", port: 0, transport: .icmp, first: t0)
        let incoming = flow(host: "probe.example", ip: "198.51.100.3", port: 51_234, direction: .incoming, first: t0)

        let v6Image = PcapWriter.headerBytes(for: v6, remote: try #require(IPAddress("2001:db8::42")))
        #expect(v6Image.count == 40 + 20)
        #expect(v6Image[0] == 0x60)
        #expect(v6Image[6] == 6)                                                    // next header: TCP
        #expect(Array(v6Image[8 ..< 24]) == [UInt8](repeating: 0, count: 15) + [1]) // ::1 local side

        let icmpImage = PcapWriter.headerBytes(for: ping, remote: try #require(IPAddress("203.0.113.7")))
        #expect(icmpImage.count == 20)
        #expect(icmpImage[9] == 1)

        let incomingImage = PcapWriter.headerBytes(for: incoming, remote: try #require(IPAddress("198.51.100.3")))
        #expect(Array(incomingImage[12 ..< 16]) == [198, 51, 100, 3])               // remote is the source
        #expect(be16(incomingImage, 20) == 51_234)
    }
}
