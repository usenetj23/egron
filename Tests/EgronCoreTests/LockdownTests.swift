import Foundation
import Testing
@testable import EgronCore

/// Lockdown (panic mode): everything stops except explicit Allow rules, the local network
/// and system essentials — and it overrides a pause.
struct LockdownTests {
    private let group = RuleGroup(name: "Core")
    private let app = AppIdentity(name: "Safari", path: "/System/Applications/Safari.app/Contents/MacOS/Safari",
                                  signing: CodeSigning(kind: .appleSystem))

    private func req(_ host: String?, ip: String? = "93.184.216.34", port: UInt16 = 443,
                     direction: TrafficDirection = .outgoing, localSubnet: Bool = false) -> ConnectionRequest {
        ConnectionRequest(app: app, host: host, ip: ip, port: port, direction: direction, onLocalSubnet: localSubnet)
    }

    private func rule(_ action: RuleAction, server: ServerMatcher = .any) -> Rule {
        Rule(action: action, condition: RuleCondition(app: .app(app.ref()), server: server), groupID: group.id)
    }

    private func engine(_ rules: [Rule], lockdown: Bool, pause: FilterPause? = nil,
                        mode: OperatingMode = .alert) -> RuleEngine {
        RuleEngine(RuleEngine.Configuration(rules: rules, groups: [group], mode: mode, pause: pause, lockdown: lockdown))
    }

    @Test func nothingPassesWithoutAnAllowRule() {
        let v = engine([], lockdown: true).evaluate(req("example.com"))
        #expect(v.action == .deny)
        #expect(v.source == .lockdown)
    }

    @Test func allowRulesKeepWorkingAndAskRulesBecomeDeny() {
        let allow = rule(.allow, server: .host("kept.example"))
        let ask = rule(.ask, server: .host("pending.example"))
        let e = engine([allow, ask], lockdown: true)
        #expect(e.evaluate(req("kept.example")).action == .allow)
        let held = e.evaluate(req("pending.example"))
        #expect(held.action == .deny)
        #expect(held.source == .lockdown)
        #expect(held.reason.contains("Lockdown"))
    }

    @Test func lockdownOverridesAPause() {
        let paused = FilterPause(until: nil)   // until restart
        let v = engine([], lockdown: true, pause: paused).evaluate(req("example.com"))
        #expect(v.action == .deny && v.source == .lockdown)
        // Without lockdown the same configuration allows everything.
        #expect(engine([], lockdown: false, pause: paused).evaluate(req("example.com")).source == .paused)
    }

    @Test func theLocalNetworkStaysReachable() {
        // A printer on this Mac's own subnet.
        let lan = engine([], lockdown: true).evaluate(req(nil, ip: "10.22.200.40", port: 9100, localSubnet: true))
        #expect(lan.action == .allow)
        // Bonjour/multicast and link-local ranges count as local too.
        let mdns = engine([], lockdown: true).evaluate(req(nil, ip: "224.0.0.251", port: 5353))
        #expect(mdns.action == .allow)
    }

    @Test func incomingNeedsAnAllowRuleButLocalIncomingStillPasses() {
        let e = engine([], lockdown: true)
        let remote = e.evaluate(req(nil, ip: "203.0.113.9", port: 22, direction: .incoming))
        #expect(remote.action == .deny && remote.source == .lockdown)
        let local = e.evaluate(req(nil, ip: "192.168.1.40", port: 22, direction: .incoming, localSubnet: true))
        #expect(local.action == .allow && local.source == .localNetworkIncoming)
    }

    @Test func systemDHCPSurvivesLockdown() {
        let configd = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: CodeSigning(kind: .appleSystem))
        let offer = ConnectionRequest(app: configd, host: nil, ip: "172.20.10.1", port: 67,
                                      transport: .udp, direction: .incoming)
        #expect(engine([], lockdown: true).evaluate(offer).source == .systemEssential)
    }

    @Test func configurationsSavedBeforeLockdownDecodeAsOff() throws {
        let json = """
        {"rules":[],"groups":[],"blocklists":[],"appGroups":[],
         "mode":"alert","filterEnabled":true,"allowIncomingFromLocalNetwork":true}
        """
        let config = try JSONDecoder().decode(RuleEngine.Configuration.self, from: Data(json.utf8))
        #expect(config.lockdown == false)
        let roundTrip = try JSONDecoder().decode(RuleEngine.Configuration.self,
                                                 from: JSONEncoder().encode(config))
        #expect(roundTrip.lockdown == false)
    }
}
