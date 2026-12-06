import Foundation
import Testing
@testable import EgronCore

/// The index may only leave out rules that cannot match: it must hand back what reading every rule would.
@Suite("Rule index") struct RuleIndexTests {
    typealias F = Fx

    private struct Seeded: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 { state = state &* 6364136223846793005 &+ 1442695040888963407; return state }
    }

    private static let apps = [F.slack, F.safari, F.node,
        AppIdentity(name: "Helper", bundleID: "com.tinyspeck.slackmacgap.helper", path: "/Applications/Slack.app/Contents/Helpers/Helper",
                    signing: .developer("Slack Technologies", team: "BQR82RBBHL"))]
    private static let hosts = ["wss-primary.slack.com", "www.example.net", "a.b.example.org", "example.org", "tracker.co.uk", "10.0.0.5"]

    private static func appMatcher(_ n: Int) -> AppMatcher {
        switch n % 6 {
        case 0: .any
        case 1: .app(AppRef(name: "Slack", bundleID: "com.tinyspeck.slackmacgap", teamID: "BQR82RBBHL"))
        case 2: .app(AppRef(name: "Safari", bundleID: "com.apple.Safari"))
        case 3: .app(AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path))
        case 4: .app(AppRef(name: "Nothing", bundleID: nil))
        default: .appleServices
        }
    }

    private static func serverMatcher(_ n: Int) -> ServerMatcher {
        switch n % 7 {
        case 0: .any
        case 1: .host("wss-primary.slack.com")
        case 2: .host("WWW.Example.NET.")
        case 3: .domain("example.org")
        case 4: .domain("slack.com")
        case 5: .cidr(CIDR("10.0.0.0/8")!)
        default: .domain("co.uk")
        }
    }

    @Test func theIndexReturnsWhatReadingEveryRuleReturns() {
        var random = Seeded(state: 7)
        let groups = [F.group, RuleGroup(name: "Off", isEnabled: false)]
        var rules: [Rule] = []
        for _ in 0..<400 {
            let a = Int.random(in: 0..<1000, using: &random), s = Int.random(in: 0..<1000, using: &random)
            var rule = F.rule([RuleAction.allow, .deny, .ask, .pass][a % 4], app: Self.appMatcher(a / 4), server: Self.serverMatcher(s),
                              port: s % 3 == 0 ? .single(443) : .any, enabled: a % 11 != 0, group: groups[s % 13 == 0 ? 1 : 0])
            if a % 17 == 0 { rule.lifetime = .until(F.t0.addingTimeInterval(-1)) }
            rules.append(rule)
        }
        let engine = F.engine(rules, groups: groups)
        var compared = 0
        for app in Self.apps {
            for host in Self.hosts.map(Optional.some) + [nil] {
                for action in [TrafficDirection.outgoing, .incoming] {
                    let request = F.req(app, host: host, ip: host == "10.0.0.5" ? "10.0.0.5" : "203.0.113.24", direction: action)
                    let expected = rules.filter { rule in
                        rule.isEnabled && rule.groupID == F.group.id && !rule.lifetime.isExpired(at: F.t0)
                            && engine.matches(rule.condition, request, action: rule.action)
                    }
                    #expect(engine.applicableRules(for: request, now: F.t0).map(\.id) == expected.map(\.id))
                    compared += expected.count
                }
            }
        }
        #expect(compared > 100)
    }
}
