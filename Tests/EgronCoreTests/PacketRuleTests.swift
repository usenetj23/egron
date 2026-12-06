import Foundation
import Testing
@testable import EgronCore

@Suite("Suricata style packet rules") struct PacketRuleTests {
    private func packet(_ payload: String, transport: String = "TCP", src: String = "192.168.1.5", dst: String = "203.0.113.9",
                        sport: UInt16 = 51000, dport: UInt16 = 80, icmp: (UInt8, UInt8)? = nil) -> CapturePacket {
        CapturePacket(timestamp: nil, srcIP: src, dstIP: dst, transport: transport, srcPort: sport, dstPort: dport,
                      payload: [UInt8](payload.utf8), icmpType: icmp?.0, icmpCode: icmp?.1)
    }

    private func rule(_ text: String) throws -> PacketRule {
        let set = PacketRuleSet(text: text)
        #expect(set.skipped.isEmpty, "\(set.skipped)")
        return try #require(set.rules.first)
    }

    @Test func readsTheCommonOptions() throws {
        let r = try rule(#"alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (msg:"Bad agent"; flow:established,to_server; content:"User-Agent|3a| evil"; nocase; classtype:trojan-activity; priority:1; sid:1000001; rev:2;)"#)
        #expect(r.message == "Bad agent" && r.sid == 1_000_001 && r.priority == 1 && r.classtype == "trojan-activity")
        #expect(r.ignoresFlow)
        #expect(r.matches(packet("GET / HTTP/1.1\r\nuser-agent: EVIL\r\n")))
        #expect(!r.matches(packet("GET / HTTP/1.1\r\nUser-Agent: good\r\n")))
        #expect(!r.matches(packet("User-Agent: evil", src: "203.0.113.9", dst: "192.168.1.5")), "direction matters")
        #expect(!r.matches(packet("User-Agent: evil", dport: 8080)))
        #expect(!r.matches(packet("User-Agent: evil", transport: "UDP")))
    }

    @Test func positionsOfContentsAreHonoured() throws {
        let r = try rule(#"alert tcp any any -> any any (msg:"p"; content:"AB"; offset:0; depth:2; content:"CD"; distance:1; within:3; content:!"ZZ"; sid:1;)"#)
        #expect(r.matches(packet("AB.CD")))
        #expect(!r.matches(packet(".AB.CD")), "outside depth")
        #expect(!r.matches(packet("ABCD")), "closer than distance")
        #expect(!r.matches(packet("AB....CD")), "beyond within")
        #expect(!r.matches(packet("AB.CD ZZ")), "negated content present")
    }

    @Test func laterContentMayNeedAnEarlierMatchToMove() throws {
        let r = try rule(#"alert tcp any any -> any any (msg:"b"; content:"A"; content:"B"; distance:0; within:1; sid:2;)"#)
        #expect(r.matches(packet("A.AB")))
    }

    @Test func listsNegationRangesSizeAndICMP() throws {
        let ports = try rule(#"alert udp any any <> [10.0.0.0/8,!10.1.0.0/16] [53,8000:8010] (msg:"l"; dsize:>3; sid:3;)"#)
        #expect(ports.matches(packet("abcd", transport: "UDP", dst: "10.2.0.1", dport: 8005)))
        #expect(ports.matches(packet("abcd", transport: "UDP", src: "10.2.0.1", dst: "1.1.1.1", sport: 53, dport: 4000)), "<> works both ways")
        #expect(!ports.matches(packet("abcd", transport: "UDP", dst: "10.1.0.1", dport: 53)), "excluded network")
        #expect(!ports.matches(packet("abc", transport: "UDP", dst: "10.2.0.1", dport: 53)))
        let ping = try rule(#"alert icmp any any -> any any (msg:"ping"; itype:8; sid:4;)"#)
        #expect(ping.matches(packet("x", transport: "ICMP", sport: 0, dport: 0, icmp: (8, 0))))
        #expect(!ping.matches(packet("x", transport: "ICMP", sport: 0, dport: 0, icmp: (0, 0))))
    }

    @Test(arguments: [
        #"alert tcp any any -> any any (msg:"re"; pcre:"/a+/"; sid:9;)"#,
        #"alert http any any -> any any (msg:"app layer"; content:"x"; sid:9;)"#,
        #"alert tcp any any -> any $HTTP_PORTS (msg:"var"; sid:9;)"#,
        #"alert tcp any any -> any any (msg:"buffer"; http_uri; content:"x"; sid:9;)"#,
        #"alert tcp any any -> any any (msg:"hex"; content:"|zz|"; sid:9;)"#,
        #"alert tcp any any -> any any (msg:"no end"; content:"x";"#,
        #"nonsense"#,
    ])
    func whatCannotBeHonouredIsSkippedNotLoosened(_ text: String) {
        let set = PacketRuleSet(text: text)
        #expect(set.rules.isEmpty && set.skipped.count == 1)
    }

    @Test func commentsAndBlankLinesAreNotRules() {
        let set = PacketRuleSet(text: "# comment\n\nalert tcp any any -> any any (msg:\"a;b\"; sid:5;)\n")
        #expect(set.rules.map(\.message) == ["a;b"] && set.skipped.isEmpty)
    }

    @Test func matchesAreSummedPerRuleAndConversation() {
        let set = PacketRuleSet(text: #"drop tcp any any -> any any (msg:"hit"; content:"x"; sid:6;)"#)
        var scan = set.scanner()
        scan.consume(packet("x")); scan.consume(packet("x")); scan.consume(packet("x", dst: "203.0.113.10")); scan.consume(packet("y"))
        #expect(scan.matches.map(\.packets) == [2, 1])
        #expect(scan.matches.first?.action == "drop" && scan.matches.first?.destination == "203.0.113.9:80")
    }
}
