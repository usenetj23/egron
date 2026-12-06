import Foundation
import Testing
@testable import EgronCore

/// Timing of a connection decision at realistic sizes. Off unless `EGRON_BENCH=1`, because it only means something in a
/// release build: `EGRON_BENCH=1 swift test -c release -Xswiftc -enable-testing --filter RuleEngineBenchmark`.
@Suite("RuleEngine benchmark", .enabled(if: ProcessInfo.processInfo.environment["EGRON_BENCH"] == "1"), .serialized)
struct RuleEngineBenchmark {
    typealias F = Fx

    private static let apps = [F.slack, F.safari, F.node] + (0..<40).map {
        AppIdentity(name: "App\($0)", bundleID: "com.example.app\($0)", path: "/Applications/App\($0).app/Contents/MacOS/App\($0)", signing: .adHoc)
    }

    private static func rules(_ count: Int) -> [Rule] {
        (0..<count).map { i in
            let app = apps[i % apps.count]
            switch i % 5 {
            case 0: return F.rule(i % 2 == 0 ? .allow : .deny, app: .app(AppRef(name: app.name, bundleID: app.bundleID)), server: .domain("svc\(i).example.com"), port: .single(443))
            case 1: return F.rule(.deny, server: .host("host\(i).tracker\(i % 97).net"))
            case 2: return F.rule(.allow, app: .app(AppRef(name: app.name, bundleID: app.bundleID)), port: .range(8000, 8100))
            case 3: return F.rule(.deny, server: .cidr(CIDR("10.\(i % 250).\(i % 200).0/24")!))
            default: return F.rule(.allow, app: .app(AppRef(name: app.name, bundleID: app.bundleID)), server: .domain("api\(i).example.org"))
            }
        }
    }

    private static func blocklist(_ count: Int) -> Blocklist {
        F.blocklist((0..<count).map { "h\($0).track\($0 % 5000).example" })
    }

    private static let requests: [(String, ConnectionRequest)] = [
        ("no rule matches (default)", F.req(F.safari, host: "www.example.net", ip: "198.51.100.7", port: 443)),
        ("a domain rule matches", F.req(apps[3], host: "x.svc5.example.com", ip: "198.51.100.8", port: 443)),
        ("a blocklist entry matches", F.req(F.safari, host: "h4000.track4000.example", ip: "198.51.100.9", port: 443)),
        ("CIDR rule matches", F.req(F.node, host: nil, ip: "10.3.3.9", port: 80)),
    ]

    private func measure(_ label: String, rules: Int, blocklist: Int) {
        let config = RuleEngine.Configuration(rules: Self.rules(rules), groups: [F.group],
                                              blocklists: blocklist > 0 ? [Self.blocklist(blocklist)] : [])
        let build = ContinuousClock()
        let started = build.now
        let engine = RuleEngine(config)
        let buildTime = started.duration(to: build.now)
        print(String(format: "== %@: %d rules, %d blocklist entries, engine built in %.2f ms", label, rules, blocklist,
                     Double(buildTime.components.attoseconds) / 1e15 + Double(buildTime.components.seconds) * 1000))
        for (name, request) in Self.requests {
            for _ in 0..<2_000 { _ = engine.evaluate(request, now: F.t0) }
            let n = 20_000
            let t = ContinuousClock()
            let s = t.now
            var sink = 0
            for _ in 0..<n { sink &+= engine.evaluate(request, now: F.t0).matchedRuleID == nil ? 0 : 1 }
            let d = s.duration(to: t.now)
            let ns = (Double(d.components.seconds) * 1e9 + Double(d.components.attoseconds) / 1e9) / Double(n)
            print(String(format: "   %-28@ %9.0f ns/decision  (%.0f per second) %d", name as NSString, ns, 1e9 / ns, sink))
        }
    }

    @Test func decisionTime() {
        measure("typical", rules: 198, blocklist: 0)
        measure("heavy rules", rules: 2_000, blocklist: 0)
        measure("very heavy rules", rules: 10_000, blocklist: 0)
        measure("typical + big blocklist", rules: 198, blocklist: 100_000)
    }
}
