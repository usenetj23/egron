import Foundation
import Testing
@testable import EgronCore

/// Monitoring mode (IDS): rules are evaluated and matched, but nothing is blocked, unless Lockdown is on.
struct MonitoringModeTests {
    private let group = RuleGroup(name: "Core")
    private let app = AppIdentity(name: "Safari", path: "/System/Applications/Safari.app/Contents/MacOS/Safari",
                                  signing: CodeSigning(kind: .appleSystem))

    private func req(_ host: String, localSubnet: Bool = false) -> ConnectionRequest {
        ConnectionRequest(app: app, host: host, ip: "93.184.216.34", port: 443, direction: .outgoing, onLocalSubnet: localSubnet)
    }

    private func engine(_ rules: [Rule], monitorOnly: Bool, lockdown: Bool = false) -> RuleEngine {
        RuleEngine(RuleEngine.Configuration(rules: rules, groups: [group], mode: .alert, lockdown: lockdown,
                                            monitorOnly: monitorOnly))
    }

    private func deny(_ host: String) -> Rule {
        Rule(action: .deny, condition: RuleCondition(app: .app(app.ref()), server: .host(host)), groupID: group.id)
    }

    @Test func aDenyRuleIsMatchedButTheConnectionIsAllowed() {
        let rule = deny("blocked.example")
        let verdict = engine([rule], monitorOnly: true).evaluate(req("blocked.example"))
        #expect(verdict.action == .allow)
        #expect(verdict.source == .rule(rule.id))
        #expect(verdict.reason.contains("Monitoring mode"))
    }

    @Test func anUndecidedConnectionIsAllowedInsteadOfAsked() {
        #expect(engine([], monitorOnly: true).evaluate(req("new.example")).action == .allow)
        #expect(engine([], monitorOnly: false).evaluate(req("new.example")).action == .ask)
    }

    @Test func lockdownStillBlocksWhileMonitoring() {
        let monitoringLockdown = engine([], monitorOnly: true, lockdown: true)
        let verdict = monitoringLockdown.evaluate(req("example.com"))
        #expect(verdict.action == .deny)
        #expect(verdict.source == .lockdown)
        #expect(monitoringLockdown.evaluate(req("printer.local", localSubnet: true)).action == .allow)
    }
}
