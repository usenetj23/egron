import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("DNS sinkhole of blocked domains") struct SinkholeModelTests {
    private final class Sent: @unchecked Sendable { var values: [DNSProxySettings?] = [] }

    @Test func sendsBlockedDomainsOnlyWhenAskedAndRespectsAllowRules() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        let sent = Sent()
        m.onDNSProxyChanged = { sent.values.append($0) }
        m.dnsResolverPort = 0
        let group = m.groups[0].id
        m.updateSettings(by: .user) { $0.dnsProtectionEnabled = true }
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain("ads.example")), groupID: group))
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("one.example")), groupID: group))
        #expect(sent.values.last??.blockedSuffixes == [])

        m.updateSettings(by: .user) { $0.dnsSinkholeBlocklists = true }
        #expect(sent.values.last??.blockedSuffixes == ["ads.example"], "a single host does not take its subdomains with it")

        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain("track.example")), groupID: group))
        #expect(sent.values.last??.blockedSuffixes == ["ads.example", "track.example"], "a new rule reaches DNS")

        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(AppIdentity(name: "A", bundleID: "a.b", path: "/a", signing: .apple).ref()),
                                                                server: .host("img.ads.example")), groupID: group))
        #expect(sent.values.last??.blockedSuffixes == ["track.example"], "DNS cannot tell apps apart, so an allowed name wins")
    }
}
