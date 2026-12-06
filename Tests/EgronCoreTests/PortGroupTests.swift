import Foundation
import Testing
@testable import EgronCore

struct PortGroupTests {
    typealias F = Fx
    private let group = PortGroup(name: "Mail", entries: ["993", "8000-8100", "udp:5353", "submission", "not a port"])

    private func engine(_ rules: [Rule], groups: [PortGroup]? = nil) -> RuleEngine {
        RuleEngine(.init(rules: rules, groups: [F.group], portGroups: groups ?? [group]))
    }

    @Test func aRuleForAGroupMatchesEveryPortOfItsEntries() {
        let rule = F.rule(.deny, port: .group(group.id))
        let e = engine([rule])
        #expect(e.evaluate(F.req(port: 993)).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(port: 8050)).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(port: 587)).matchedRuleID == rule.id, "a service name stands for its ports")
        #expect(e.evaluate(F.req(port: 443)).matchedRuleID == nil)
        #expect(e.evaluate(F.req(port: 8101)).matchedRuleID == nil)
    }

    @Test func anEntryForOneProtocolOnlyMatchesThatProtocol() {
        let rule = F.rule(.deny, port: .group(group.id))
        let e = engine([rule])
        #expect(e.evaluate(F.req(port: 5353, transport: .udp)).matchedRuleID == rule.id)
        #expect(e.evaluate(F.req(port: 5353, transport: .tcp)).matchedRuleID == nil)
    }

    @Test func theRulesOwnProtocolNarrowsTheGroup() {
        let tcpOnly = F.rule(.deny, port: .group(group.id), transport: .tcp)
        let e = engine([tcpOnly])
        #expect(e.evaluate(F.req(port: 993, transport: .tcp)).matchedRuleID == tcpOnly.id)
        #expect(e.evaluate(F.req(port: 5353, transport: .udp)).matchedRuleID == nil, "the udp entry cannot meet a tcp rule")
    }

    @Test func aMissingGroupMatchesNothing() {
        let rule = F.rule(.deny, port: .group(UUID()))
        #expect(engine([rule]).evaluate(F.req()).matchedRuleID == nil)
    }

    @Test func aSinglePortRuleIsMoreSpecificThanTheGroupRange() {
        let allow = F.rule(.allow, port: .single(8050))
        let deny = F.rule(.deny, port: .group(group.id))
        #expect(engine([deny, allow]).evaluate(F.req(port: 8050)).matchedRuleID == allow.id)
    }

    @Test func entriesAreReadInTheAcceptedForms() {
        #expect(PortGroup.items(for: "443").map(\.low) == [443])
        #expect(PortGroup.items(for: "443/tcp").first?.transport == .tcp)
        #expect(PortGroup.items(for: "TCP:22").first?.transport == .tcp)
        #expect(PortGroup.items(for: "dhcp").map(\.low) == [67, 68])
        #expect(PortGroup.isValid("1-65535"))
        #expect(!PortGroup.isValid("0"))
        #expect(!PortGroup.isValid("90-80"))
        #expect(!PortGroup.isValid("70000"))
        #expect(!PortGroup.isValid("nonsense"))
        #expect(PortGroup.kind(of: "https") == .service)
        #expect(PortGroup.kind(of: "tcp:443") == .port)
        #expect(PortGroup.kind(of: "20-30") == .range)
    }

    @Test func theMatcherAndTheConfigurationSurviveEncoding() throws {
        let port = PortMatcher.group(group.id)
        #expect(try JSONDecoder().decode(PortMatcher.self, from: JSONEncoder().encode(port)) == port)
        let config = RuleEngine.Configuration(rules: [], groups: [F.group], portGroups: [group])
        let back = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONEncoder().encode(config))
        #expect(back.portGroups == [group])
    }

    @Test func aConfigurationSavedBeforePortGroupsStillLoads() throws {
        let config = RuleEngine.Configuration(rules: [], groups: [F.group])
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(config)) as? [String: Any])
        json.removeValue(forKey: "portGroups")
        let back = try JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(back.portGroups.isEmpty)
    }
}
