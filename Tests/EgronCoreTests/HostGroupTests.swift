import Foundation
import Testing
@testable import EgronCore

struct HostGroupTests {
    typealias F = Fx
    private let group = HostGroup(name: "Web", entries: ["203.0.113.0/24", "api.example.com", "*.slack.com", "not an entry"])

    private func engine(_ rules: [Rule]) -> RuleEngine {
        RuleEngine(.init(rules: rules, groups: [F.group], hostGroups: [group]))
    }

    @Test func aRuleForAGroupMatchesAddressesNamesAndDomains() {
        let rule = F.rule(.deny, server: .group(group.id))
        let e = engine([rule])
        #expect(e.evaluate(F.req(host: nil, ip: "203.0.113.7")).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(host: "api.example.com", ip: "198.51.100.1")).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(host: "files.slack.com", ip: "198.51.100.1")).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(host: "www.example.com", ip: "198.51.100.1")).matchedRuleID == nil)
        #expect(group.matchers.count == 3)
    }

    @Test func aGroupRanksAsTheEntryThatMatched() {
        let deny = F.rule(.deny, server: .domain("example.com"))
        let allow = F.rule(.allow, server: .group(group.id))
        // The exact host entry is more specific than the domain.
        #expect(engine([deny, allow]).evaluate(F.req(host: "api.example.com", ip: "198.51.100.1")).matchedRuleID == allow.id)
    }

    @Test func aMissingGroupMatchesNothing() {
        let rule = F.rule(.deny, server: .group(UUID()))
        #expect(engine([rule]).evaluate(F.req()).matchedRuleID == nil)
    }

    @Test func theMatcherSurvivesEncoding() throws {
        let server = ServerMatcher.group(group.id)
        #expect(try JSONDecoder().decode(ServerMatcher.self, from: JSONEncoder().encode(server)) == server)
    }

    @Test(arguments: [("10.0.0.5-10.0.0.40", "10.0.0.5", "10.0.0.40"), ("192.168.1.10-20", "192.168.1.10", "192.168.1.20"),
                      ("0.0.0.0-255.255.255.255", "0.0.0.0", "255.255.255.255"), ("2001:db8::1-2001:db8::ff", "2001:db8::1", "2001:db8::ff")])
    func aRangeCoversExactlyItsAddresses(entry: String, first: String, last: String) throws {
        let subnets = try #require(HostGroup.subnets(ofRange: entry))
        func covered(_ address: String) -> Bool { IPAddress(address).map { ip in subnets.contains { $0.contains(ip) } } ?? false }
        #expect(covered(first) && covered(last))
        let size = subnets.reduce(0.0) { $0 + pow(2, Double($1.network.bitWidth - $1.prefixLength)) }
        let low = IPAddress(first)!.bytes.suffix(4).reduce(0.0) { $0 * 256 + Double($1) }
        let high = IPAddress(last)!.bytes.suffix(4).reduce(0.0) { $0 * 256 + Double($1) }
        #expect(size == high - low + 1)
    }

    @Test func aReversedRangeOrMistypedAddressIsNotAnEntry() {
        #expect(!HostGroup.isValid("10.0.0.9-10.0.0.1"))
        #expect(!HostGroup.isValid("10.0.0.300"))
        #expect(!HostGroup.isValid("10.0.0.1-2001:db8::1"))
        #expect(HostGroup.isValid("my-host.example.com"))
    }

    @Test(arguments: [("10.0.0.1", HostGroup.EntryKind.address, 1.0 as Double?), ("10.0.0.0/24", .subnet, 256),
                      ("10.0.0.5-10.0.0.8", .range, 4), ("example.com", .name, nil), ("*.example.com", .domain, nil)])
    func anEntryKnowsItsFormAndSize(entry: String, kind: HostGroup.EntryKind, count: Double?) {
        #expect(HostGroup.kind(of: entry) == kind)
        #expect(HostGroup.addressCount(of: entry) == count)
    }
}

struct NetworkObjectTests {
    @Test func aHostNetworkOrRangeHoldsOneEntryOfItsKind() {
        #expect(HostGroup(name: "a", entries: ["203.0.113.5"], kind: .host).isWellFormed)
        #expect(HostGroup(name: "a", entries: ["example.com"], kind: .host).isWellFormed)
        #expect(HostGroup(name: "a", entries: ["10.0.0.0/24"], kind: .network).isWellFormed)
        #expect(HostGroup(name: "a", entries: ["10.0.0.5-10.0.0.40"], kind: .range).isWellFormed)
        #expect(!HostGroup(name: "a", entries: ["10.0.0.0/24"], kind: .host).isWellFormed)
        #expect(!HostGroup(name: "a", entries: ["203.0.113.5"], kind: .range).isWellFormed)
        #expect(!HostGroup(name: "a", entries: ["203.0.113.5", "example.com"], kind: .host).isWellFormed)
        #expect(HostGroup(name: "a", entries: ["203.0.113.5", "example.com"], kind: .group).isWellFormed)
    }

    @Test func aGroupSavedBeforeObjectsIsAGroup() throws {
        let id = UUID()
        let json = Data(#"{"id":"\#(id.uuidString)","name":"Old","entries":["10.0.0.0/8"]}"#.utf8)
        let group = try JSONDecoder().decode(HostGroup.self, from: json)
        #expect(group.kind == .group)
        #expect(group.entries == ["10.0.0.0/8"])
    }

    @Test func anObjectIsUsedByRulesLikeAGroup() {
        let host = HostGroup(name: "Printer", entries: ["203.0.113.9"], kind: .host)
        let rule = Fx.rule(.deny, server: .group(host.id))
        let engine = RuleEngine(.init(rules: [rule], groups: [Fx.group], hostGroups: [host]))
        #expect(engine.evaluate(Fx.req(host: nil, ip: "203.0.113.9")).matchedRuleID == rule.id)
        #expect(engine.evaluate(Fx.req(host: nil, ip: "203.0.113.10")).matchedRuleID == nil)
    }
}
