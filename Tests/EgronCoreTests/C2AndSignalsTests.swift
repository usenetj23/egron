import Foundation
import Testing
@testable import EgronCore

// MARK: - Test-side capture construction
//
// Same shape as PcapReaderTests' helpers (duplicated rather than shared, so each suite can change
// its own fixtures without coupling two agents' files).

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

private func be16(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xff)] }

/// A classic pcap image: 24-byte global header plus records.
private func image(magic: UInt32 = 0xa1b2_c3d4, bigEndian: Bool = true, linkType: UInt32 = 101,
                   records: [Rec]) -> Data {
    func word(_ value: UInt32) -> [UInt8] {
        bigEndian ? be32(value) : Array(be32(value).reversed())
    }
    var out: [UInt8] = be32(magic) + [0x00, 0x02, 0x00, 0x04] + word(0) + word(0) + word(262_144) + word(linkType)
    for record in records {
        let length = UInt32(record.body.count)
        out += word(record.seconds) + word(record.micros)
        out += word(record.incl ?? length) + word(record.orig ?? length)
        out += record.body
    }
    return Data(out)
}

private func ipv4(_ proto: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> [UInt8] {
    var out: [UInt8] = [0x45, 0x00]
    out += be16(UInt16(20 + payload.count))
    out += be16(0) + be16(0x4000)
    out += [64, proto] + be16(0)
    out += src + dst
    out += payload
    return out
}

private func ipv4TCP(src: [UInt8], dst: [UInt8], srcPort: UInt16, dstPort: UInt16, payload: [UInt8]) -> [UInt8] {
    var transport: [UInt8] = be16(srcPort) + be16(dstPort)
    transport += be32(0) + be32(0)                        // seq, ack
    transport += [0x50, 0x18] + be16(65_535) + be16(0) + be16(0)
    return ipv4(6, src: src, dst: dst, payload: transport + payload)
}

private func ipv4UDP(src: [UInt8], dst: [UInt8], srcPort: UInt16, dstPort: UInt16, payload: [UInt8]) -> [UInt8] {
    let transport = be16(srcPort) + be16(dstPort) + be16(UInt16(8 + payload.count)) + be16(0)
    return ipv4(17, src: src, dst: dst, payload: transport + payload)
}

private func ipv4ICMP(src: [UInt8], dst: [UInt8], type: UInt8, body: [UInt8]) -> [UInt8] {
    let transport: [UInt8] = [type, 0x00] + be16(0) + be16(7) + be16(1)
    return ipv4(1, src: src, dst: dst, payload: transport + body)
}

private func ethernet(_ packet: [UInt8]) -> [UInt8] {
    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55] + be16(0x0800) + packet
}

/// One pcapng section: section header, one raw-IP interface, one enhanced packet block.
private func pcapng(_ packet: [UInt8], timestampSeconds: Double = 1_800_000_000) -> Data {
    let padded = ((packet.count + 3) / 4) * 4
    let ticks = UInt64((timestampSeconds * 1_000_000).rounded())
    var out: [UInt8] = be32(0x0a0d_0d0a) + be32(28) + be32(0x1a2b_3c4d) + be16(2) + be16(0)
    out += [UInt8](repeating: 0xff, count: 8) + be32(28)                    // section header
    out += be32(1) + be32(20) + be16(101) + be16(0) + be32(262_144) + be32(20)   // interface description
    out += be32(6) + be32(UInt32(32 + padded)) + be32(0)                   // enhanced packet block
    out += be32(UInt32(ticks >> 32)) + be32(UInt32(ticks & 0xffff_ffff))
    out += be32(UInt32(packet.count)) + be32(UInt32(packet.count))
    out += packet + [UInt8](repeating: 0, count: padded - packet.count)
    out += be32(UInt32(32 + padded))
    return Data(out)
}

private func hex(_ string: String) -> [UInt8] {
    var out: [UInt8] = []
    var index = string.startIndex
    while index < string.endIndex {
        let next = string.index(index, offsetBy: 2)
        out.append(UInt8(string[index ..< next], radix: 16) ?? 0)
        index = next
    }
    return out
}

@Suite("C2 fingerprint table and pcap payload signals")
struct C2AndSignalsTests {
    static let client: [UInt8] = [198, 51, 100, 7]
    static let server: [UInt8] = [203, 0, 113, 9]

    /// The same TLS 1.2 ClientHello as in TlsFingerprintTests, whose JA3 the reference parser fixed.
    static let hello12 = hex("160301006b010000670303aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        + "aaaaaaaaaaaaaaaaaaaaaa000004c02fc03000003b0000001500130000106332"
        + "2e6164766572736172792e6f7267000a00060004001d0017000b000201000010"
        + "000e000c02683208687474702f312e31")

    /// 64 distinct pseudo-random bytes: entropy exactly 6.0 bits/byte, and ≥ 48 bytes long.
    static func randomHead() -> [UInt8] {
        hex("39a61380ed5ac734a10e7be855c22f9c0976e350bd2a970471de4bb82592"
            + "ff6cd946b3208dfa67d441ae1b88f562cf3ca91683f05dca37a4117eeb58c5329f0c")
    }

    /// A plausible DNS query for example.org over UDP.
    static func dnsQuery() -> [UInt8] {
        var out: [UInt8] = be16(0x1234) + be16(0x0100) + be16(1) + be16(0) + be16(0) + be16(0)
        out += [7] + Array("example".utf8) + [3] + Array("org".utf8) + [0] + be16(1) + be16(1)
        return out
    }

    // MARK: (a) the shipped C2 table

    @Test("The table arrived intact: 13 profiles, 32-hex JA3s, no duplicates, no JA4 yet")
    func tableIntegrity() {
        #expect(C2Fingerprints.profiles.count == 13)
        #expect(C2Fingerprints.ja3ProfileCount == 13)
        #expect(C2Fingerprints.ja4ProfileCount == 0, "the reference table ships no JA4 values yet")
        let hashes = C2Fingerprints.profiles.compactMap(\.ja3)
        #expect(Set(hashes).count == hashes.count, "duplicate hashes would silently hide a profile")
        for profile in C2Fingerprints.profiles {
            #expect(profile.ja3?.count == 32, "JA3 is an MD5 hex digest")
            #expect(profile.ja3?.lowercased() == profile.ja3)
            #expect(!profile.source.isEmpty && !profile.provenance.isEmpty, "a C2 hit must say where it came from")
            #expect(profile.alertSeverity == .critical)
        }
    }

    @Test("lookup finds Cobalt Strike by JA3, tolerates case and padding, and names what matched")
    func lookupByJA3() throws {
        let hit = try #require(C2Fingerprints.lookup(ja3: "a0e9f5d64349fb13191bc781f81f42e1", ja4: nil))
        #expect(hit.framework == "Cobalt Strike")
        #expect(hit.matchedBy == .ja3)
        #expect(hit.confidence == 95)
        #expect(hit.severity == "critical")
        #expect(hit.profile.source.contains("Fox-IT"))

        let shouted = try #require(C2Fingerprints.lookup(ja3: "  A0E9F5D64349FB13191BC781F81F42E1 ", ja4: nil))
        #expect(shouted.name == hit.name)
        #expect(C2Fingerprints.lookup(ja3: "00000000000000000000000000000000", ja4: "t12d0204h2_c2_h2") == nil)
        #expect(C2Fingerprints.lookup(ja3: nil, ja4: nil) == nil)
        #expect(C2Fingerprints.lookup(ja3: "", ja4: "") == nil)
    }

    @Test("A capture whose ClientHello matches a profile raises a c2Fingerprint signal, once per window")
    func c2HitThroughTheWalk() throws {
        // No pcap can be crafted to hash to a real-world OSINT JA3 — MD5 is not invertible — so the
        // profile below carries the JA3 this parser computes for the fixture. That still exercises
        // the real wiring (walk → TLS parse → index → signal → cooldown key), and the last two
        // assertions pin the JA4 half of the index, which the shipped table cannot exercise at all.
        let reference = try #require(TlsFingerprint.clientHello(C2AndSignalsTests.hello12))
        let profile = C2Profile(name: "Fixture Implant", framework: "Fixture Framework",
                                threatType: "botnet_cc", ja3: reference.ja3, ja4: nil,
                                confidence: 90, severity: "critical", source: "synthetic test fixture",
                                provenance: "test only — not OSINT",
                                description: "matches the known-answer ClientHello and nothing else")
        let packet = ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_700, dstPort: 443,
                             payload: Self.hello12)
        let report = PcapSignals.scan(image(records: [Rec(body: packet),
                                                      Rec(seconds: 1_800_000_010, body: packet)]),
                                      c2Index: C2Index(profiles: [profile]))
        let hits = report.signals.filter { $0.kind == .c2Fingerprint }
        #expect(hits.count == 1, "Wiretap's 300 s per (host, profile) window")
        let hit = try #require(hits.first)
        #expect(hit.c2?.name == "Fixture Implant" && hit.c2?.matchedBy == .ja3)
        #expect(hit.ja3 == reference.ja3 && hit.sni == "c2.adversary.org")
        #expect(hit.detail.contains("matched by JA3"))

        let byJA4 = C2Profile(name: "JA4-only Implant", framework: "Fixture Framework", threatType: "botnet_cc",
                              ja3: nil, ja4: reference.ja4Lite, confidence: 80, severity: "high",
                              source: "synthetic test fixture", provenance: "test only — not OSINT",
                              description: "reachable only through the JA4 half of the index")
        let ja4Report = PcapSignals.scan(image(records: [Rec(body: packet)]),
                                         c2Index: C2Index(profiles: [byJA4]))
        let ja4Hit = try #require(ja4Report.signals.first { $0.kind == .c2Fingerprint })
        #expect(ja4Hit.c2?.matchedBy == .ja4)

        // The shipped table must stay silent on the known-answer hello: a C2 false positive on an
        // ordinary ClientHello would make the whole feature untrustworthy.
        #expect(PcapSignals.scan(image(records: [Rec(body: packet)])).signals.allSatisfy { $0.c2 == nil })
    }

    // MARK: (b) entropy

    @Test("Entropy known vectors: repetition 0, 64 distinct bytes 6.0, a full byte range 8.0")
    func entropyVectors() {
        let repeats = [UInt8](repeating: 0x61, count: 64)
        #expect(PcapSignals.shannonEntropy(repeats[0 ..< repeats.count]) == 0)
        let distinct: [UInt8] = Array(0 ..< 64)
        #expect(PcapSignals.shannonEntropy(distinct[0 ..< distinct.count]) == 6.0)
        let full: [UInt8] = (0 ..< 256).map { UInt8($0) }
        #expect(PcapSignals.shannonEntropy(full[0 ..< full.count]) == 8.0)
        let two = Array("abababababababababababababababababababababababab".utf8)
        #expect(PcapSignals.shannonEntropy(two[0 ..< two.count]) == 1.0)
        #expect(PcapSignals.shannonEntropy([UInt8]()[0 ..< 0]) == 0)
        let random = C2AndSignalsTests.randomHead()
        #expect(PcapSignals.shannonEntropy(random[0 ..< random.count]) == 6.0)
    }

    // MARK: (c) protocol ↔ port table

    @Test("The DNS header test walks labels like Wiretap's does")
    func dnsPlausibility() {
        let query = C2AndSignalsTests.dnsQuery()
        #expect(PcapSignals.looksLikeDNS(query[0 ..< query.count]))
        let truncatedHeader = Array(query.prefix(12))
        #expect(!PcapSignals.looksLikeDNS(truncatedHeader[0 ..< truncatedHeader.count]))
        var brokenQDCount = query
        brokenQDCount[4] = 0; brokenQDCount[5] = 0                       // qdcount 0 is not a query
        #expect(!PcapSignals.looksLikeDNS(brokenQDCount[0 ..< brokenQDCount.count]))
        let noise = C2AndSignalsTests.randomHead()
        #expect(!PcapSignals.looksLikeDNS(noise[0 ..< noise.count]))
    }

    @Test("Protocol/port mismatch fires in both directions, with Wiretap's wording on its half")
    func mismatchBothWays() {
        func head(_ text: String) -> ArraySlice<UInt8> {
            let bytes = Array(text.utf8)
            return bytes[0 ..< bytes.count]
        }
        // Wiretap's forward table.
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 80, head: head("GET /a HTTP/1.1")) == nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 80, head: head("\u{16}\u{03}\u{01} junk"))
                == "non-HTTP payload on tcp/80")
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 443, head: head("\u{16}\u{03}\u{03} tls")) == nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 443, head: head("GET /a HTTP/1.1"))
                == "non-TLS payload on tcp/443 (HTTPS port)")
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 22, head: head("SSH-2.0-OpenSSH_9.6")) == nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 22, head: head("GET /a HTTP/1.1"))
                == "non-SSH payload on tcp/22")
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 25, head: head("EHLO mail.example.org\r\n")) == nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 25, head: head("\u{00}\u{01}\u{02}\u{03}"))
                == "non-SMTP payload on tcp/25 (expected printable commands)")
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 853, head: head("plain dns"))
                == "cleartext on tcp/853 (DNS-over-TLS port)")

        // Egron's reverse pass: a known magic on a port that does not advertise it.
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 9000, head: head("GET /a HTTP/1.1"))
                == "HTTP payload on tcp/9000, not an HTTP port")
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 8080, head: head("GET /a HTTP/1.1")) == nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 2222, head: head("SSH-2.0-dropbear"))
                == "SSH banner on tcp/2222, not ssh")
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 8443, head: head("\u{16}\u{03}\u{01} tls"))
                == "TLS record on tcp/8443, not an HTTPS port")
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 853, head: head("\u{16}\u{03}\u{01} tls")) == nil)

        let query = C2AndSignalsTests.dnsQuery()
        #expect(PcapSignals.protocolMismatchReason(transport: "UDP", port: 53, head: query[0 ..< query.count]) == nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "UDP", port: 5353, head: query[0 ..< query.count])
                == "DNS message on udp/5353, not DNS")
        let noise = C2AndSignalsTests.randomHead()
        #expect(PcapSignals.protocolMismatchReason(transport: "UDP", port: 53, head: noise[0 ..< noise.count])
                == "non-DNS payload on udp/53")
        // ICMP has no port to judge.
        #expect(PcapSignals.protocolMismatchReason(transport: "ICMP", port: 0, head: head("anything")) == nil)
        #expect(PcapSignals.protocolMismatchReason(transport: "TCP", port: 80, head: [UInt8]()[0 ..< 0]) == nil)
    }

    // MARK: (d) stratum markers

    @Test("Stratum: one mining.* verb is conclusive, generic words need a partner")
    func stratumMarkers() {
        func slice(_ text: String) -> ArraySlice<UInt8> {
            let bytes = Array(text.utf8)
            return bytes[0 ..< bytes.count]
        }
        #expect(PcapSignals.stratumMarker(in: slice(#"{"method":"mining.subscribe","params":["xmrig"]}"#)) == "mining.")
        #expect(PcapSignals.stratumMarker(in: slice(#"{"method":"mining.submit","id":1}"#)) == "mining.")
        #expect(PcapSignals.stratumMarker(in: slice(#"{"login":"a","job":"b"}"#)) != nil, "two generic markers")
        #expect(PcapSignals.stratumMarker(in: slice(#"{"login":"a"}"#)) == nil, "one generic marker is not enough")
        #expect(PcapSignals.stratumMarker(in: slice("GET /index.html HTTP/1.1")) == nil)
        #expect(PcapSignals.stratumMarker(in: [UInt8]()[0 ..< 0]) == nil)
    }

    // MARK: (e) the pcap scan

    @Test("A ClientHello in a capture yields its JA3/JA4-lite/SNI, and repeats are reported once per host")
    func clientHelloThroughTheWalk() throws {
        let packet = ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_234, dstPort: 443,
                             payload: Self.hello12)
        let report = PcapSignals.scan(image(records: [Rec(body: packet), Rec(body: packet)]))

        #expect(report.packetCount == 2)
        #expect(!report.truncated)
        let hellos = report.signals.filter { $0.kind == .tlsClientHello }
        #expect(hellos.count == 1, "one fingerprint per (host, JA3), not one per packet")
        let hello = try #require(hellos.first)
        #expect(hello.dstIP == "203.0.113.9" && hello.dstPort == 443 && hello.transport == "TCP")
        #expect(hello.srcIP == "198.51.100.7")
        #expect(hello.ja3 == "543aeeb4a8f94c3d9a5ab55233bc0d21")
        #expect(hello.ja4Lite == "t12d0204h2_c2_h2")
        #expect(hello.sni == "c2.adversary.org")
        #expect(hello.tlsVersion == "12")
        #expect(hello.c2 == nil, "this handshake is not a known C2 profile")
        #expect(!report.signals.contains { $0.kind == .protocolMismatch }, "TLS on 443 is exactly what the port says")
    }

    @Test("High-entropy cleartext fires on a non-DNS port and honours the per-host cooldown")
    func highEntropyAndCooldown() throws {
        let noise = C2AndSignalsTests.randomHead()
        let packet = ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_000, dstPort: 8000, payload: noise)
        // A second connection to the same host: only a flow's first payload is judged.
        let again = ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_010, dstPort: 8000, payload: noise)

        let soon = PcapSignals.scan(image(records: [Rec(body: packet),
                                                    Rec(seconds: 1_800_000_005, body: again)]))
        #expect(soon.signals.filter { $0.kind == .highEntropy }.count == 1, "600 s per host")
        let hit = try #require(soon.signals.first { $0.kind == .highEntropy })
        #expect(hit.entropyBitsPerByte == 6.0)
        #expect(hit.payloadBytes == 64)
        #expect(hit.detail.contains("6.0 bits/byte"))
        #expect(hit.occurredAt == Date(timeIntervalSince1970: 1_800_000_000))

        let later = PcapSignals.scan(image(records: [Rec(body: packet),
                                                     Rec(seconds: 1_800_000_700, body: again)]))
        #expect(later.signals.filter { $0.kind == .highEntropy }.count == 2, "past the window it fires again")

        // Structured cleartext does not fire, and DNS ports are excluded by the Wiretap rule.
        let request = Array("GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)
        #expect(PcapSignals.scan(image(records: [Rec(body: ipv4TCP(src: Self.client, dst: Self.server,
                                                                  srcPort: 51_001, dstPort: 8000,
                                                                  payload: request + request))]))
                .signals.filter { $0.kind == .highEntropy }.isEmpty)
        let overDNS = PcapSignals.scan(image(records: [Rec(body: ipv4UDP(src: Self.client, dst: [1, 1, 1, 1],
                                                                       srcPort: 51_002, dstPort: 53, payload: noise))]))
        #expect(overDNS.signals.filter { $0.kind == .highEntropy }.isEmpty, "udp/53 is excluded")
        #expect(overDNS.signals.contains { $0.kind == .protocolMismatch }, "but a non-DNS blob on 53 is still reported")
    }

    @Test("HTTP riding a non-HTTP port and stratum on a pool port both surface as signals")
    func mismatchAndStratumThroughTheWalk() throws {
        let http = Array("GET /tunnel HTTP/1.1\r\nHost: x.example\r\n\r\n".utf8)
        let mismatch = PcapSignals.scan(image(records: [Rec(body: ipv4TCP(src: Self.client, dst: Self.server,
                                                                        srcPort: 51_010, dstPort: 9000, payload: http))]))
        let mismatchHit = try #require(mismatch.signals.first { $0.kind == .protocolMismatch })
        #expect(mismatchHit.detail == "HTTP payload on tcp/9000, not an HTTP port")

        let stratum = Array(#"{"method":"mining.subscribe","params":["xmrig/6.21.0","id"]}"#.utf8)
        let mining = PcapSignals.scan(image(records: [Rec(body: ipv4TCP(src: Self.client, dst: [185, 199, 20, 5],
                                                                     srcPort: 51_011, dstPort: 3333, payload: stratum))]))
        let mined = try #require(mining.signals.first { $0.kind == .stratum })
        #expect(mined.dstPort == 3333)
        #expect(mined.detail.contains("mining."))
        #expect(mined.detail.contains("known mining-pool port"))
        #expect(mining.signals.filter { $0.kind == .highEntropy }.isEmpty, "ASCII JSON is not high entropy")

        let otherPort = PcapSignals.scan(image(records: [Rec(body: ipv4TCP(src: Self.client, dst: [185, 199, 20, 5],
                                                                        srcPort: 51_012, dstPort: 8080,
                                                                        payload: stratum))]))
        let minedElsewhere = try #require(otherPort.signals.first { $0.kind == .stratum })
        #expect(!minedElsewhere.detail.contains("pool"), "the pool annotation is only for real pool ports")
    }

    @Test("ICMP tunnelling needs three fat echoes in the window; a normal ping stays quiet")
    func icmpTunnel() {
        let fat = [UInt8](repeating: 0x41, count: 60)
        let thin = Array("abcdefgh".utf8)
        let tunnel = PcapSignals.scan(image(records: [
            Rec(body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
            Rec(seconds: 1_800_000_002, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
            Rec(seconds: 1_800_000_004, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
        ]))
        let hits = tunnel.signals.filter { $0.kind == .icmpTunnel }
        #expect(hits.count == 1, "the third hit in the window is the alert, not each one")
        #expect(hits.first?.transport == "ICMP")
        #expect(hits.first?.detail.contains("60 B") ?? false)

        let quiet = PcapSignals.scan(image(records: [
            Rec(body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: thin)),
            Rec(seconds: 1_800_000_001, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: thin)),
            Rec(seconds: 1_800_000_002, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: thin)),
        ]))
        #expect(quiet.signals.isEmpty, "an 8-byte ping body is normal")

        let spread = PcapSignals.scan(image(records: [
            Rec(body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
            Rec(seconds: 1_800_000_001, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
            Rec(seconds: 1_800_000_600, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
            Rec(seconds: 1_800_000_601, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
            Rec(seconds: 1_800_000_602, body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8, body: fat)),
        ]))
        #expect(spread.signals.filter { $0.kind == .icmpTunnel }.count == 1, "the window restarts after 300 s")
    }

    // MARK: (f) the walk itself

    @Test("pcapng (what tcpdump writes by default) is walked, timestamps and all")
    func pcapngWalk() throws {
        let packet = ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_300, dstPort: 443, payload: Self.hello12)
        let report = PcapSignals.scan(pcapng(packet))
        #expect(report.packetCount == 1)
        #expect(!report.truncated)
        let hello = try #require(report.signals.first { $0.kind == .tlsClientHello })
        #expect(hello.ja3 == "543aeeb4a8f94c3d9a5ab55233bc0d21")
        let moment = try #require(hello.occurredAt)
        #expect(abs(moment.timeIntervalSince1970 - 1_800_000_000) < 1)
    }

    @Test("Ethernet captures and both pcap byte orders decode; an unknown link type says so")
    func linkTypesAndByteOrders() throws {
        let request = Array("GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n".utf8)
        let overEthernet = image(linkType: 1, records: [
            Rec(body: ethernet(ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_400, dstPort: 80,
                                       payload: request))),
        ])
        let ethernetReport = PcapSignals.scan(overEthernet)
        #expect(ethernetReport.packetCount == 1 && !ethernetReport.truncated)
        #expect(ethernetReport.signals.filter { $0.kind == .protocolMismatch }.isEmpty, "HTTP on 80 is honest")

        let noisy = image(magic: 0xd4c3_b2a1, bigEndian: false, records: [
            Rec(body: ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_401, dstPort: 8000,
                              payload: C2AndSignalsTests.randomHead())),
        ])
        let littleEndian = PcapSignals.scan(noisy)
        #expect(littleEndian.packetCount == 1)
        #expect(littleEndian.signals.contains { $0.kind == .highEntropy })

        let unknownLink = image(linkType: 227, records: [
            Rec(body: ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_402, dstPort: 8000,
                              payload: C2AndSignalsTests.randomHead())),
        ])
        let unsupported = PcapSignals.scan(unknownLink)
        #expect(unsupported.packetCount == 1, "records are still counted")
        #expect(unsupported.truncated && unsupported.signals.isEmpty, "but nothing is claimed about their payloads")
    }

    @Test("Honesty flags: a record cut by end of file, the packet ceiling, and the signal ceiling")
    func truncationIsReported() {
        let noise = C2AndSignalsTests.randomHead()
        var body = image(records: [Rec(body: ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_500,
                                                     dstPort: 8000, payload: noise))])
        body.append(contentsOf: [0x00, 0x01, 0x02])          // trailing bytes too short for a record
        #expect(PcapSignals.scan(body).truncated)

        let cut = image(records: [Rec(body: noise, incl: 10_000, orig: 10_000)])
        let cutReport = PcapSignals.scan(cut)
        #expect(cutReport.packetCount == 0 && cutReport.truncated, "a record bigger than the file is not a packet")

        let many = image(records: (0 ..< 10).map { _ in
            Rec(body: ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_500, dstPort: 8000, payload: noise))
        })
        let capped = PcapSignals.packets(many, maxPackets: 3) { _ in }
        #expect(capped.packetCount == 3 && capped.truncated)

        let flooded = image(records: (0 ..< 20).map { index in
            // 64 distinct bytes each: entropy stays at 6.0, and distinct (src, dst) pairs keep the
            // per-host cooldown from swallowing findings the ceiling test needs.
            let rotated = (0 ..< 64).map { byte in UInt8((byte + index * 7) % 256) }
            return Rec(body: ipv4TCP(src: [10, 0, UInt8(index), 1], dst: [203, 0, 113, UInt8(10 + index)],
                                     srcPort: 51_500, dstPort: 8000, payload: rotated))
        })
        let limited = PcapSignals.scan(flooded, maxSignals: 4)
        #expect(limited.signals.count == 4 && limited.truncated)
    }

    @Test("The packet callback sees ports, payload and ICMP types")
    func callbackSeesDecodedPackets() {
        var seen: [(String, UInt16, Int, UInt8?)] = []
        var records = [Rec(body: ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_600, dstPort: 443,
                                         payload: Self.hello12)),
                       Rec(body: ipv4UDP(src: Self.client, dst: [1, 1, 1, 1], srcPort: 53_000, dstPort: 53,
                                         payload: C2AndSignalsTests.dnsQuery())),
                       Rec(body: ipv4ICMP(src: Self.client, dst: Self.server, type: 8,
                                          body: [UInt8](repeating: 0x42, count: 32)))]
        // A non-first fragment must not be decoded as if it carried a transport header.
        var fragment = ipv4TCP(src: Self.client, dst: Self.server, srcPort: 51_601, dstPort: 80,
                               payload: Array("GET / HTTP/1.1".utf8))
        fragment[6] = 0x00; fragment[7] = 0x03                // more fragments, offset 0… set MF + offset
        fragment[8] = 0x00; fragment[9] = 0x08                // fragment offset 1 → not the first
        records.append(Rec(body: fragment))

        let stats = PcapSignals.packets(image(records: records)) { packet in
            seen.append((packet.transport, packet.dstPort, packet.payload.count, packet.icmpType))
        }
        #expect(stats.packetCount == 4)
        #expect(seen.count == 3, "the fragment produced no ports, so no packet record")
        #expect(seen.contains { $0.0 == "TCP" && $0.1 == 443 && $0.2 == Self.hello12.count })
        #expect(seen.contains { $0.0 == "UDP" && $0.1 == 53 })
        #expect(seen.contains { $0.0 == "ICMP" && $0.2 == 32 && $0.3 == 8 })
    }
}
