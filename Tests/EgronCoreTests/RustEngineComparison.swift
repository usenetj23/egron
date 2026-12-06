import Darwin
import Foundation
import Testing
@testable import EgronCore

/// The Rust engine (`rust/egron-engine`) against the Swift one: the same verdicts, reasons included, and the same timing,
/// memory and energy. Off unless `EGRON_RUST_DYLIB` names `libegron_engine.dylib`. For the timings build release:
/// `EGRON_RUST_DYLIB=$PWD/rust/egron-engine/target/release/libegron_engine.dylib swift test -c release -Xswiftc -enable-testing --filter RustEngineComparison`
private let rustLibrary = ProcessInfo.processInfo.environment["EGRON_RUST_DYLIB"]

private func country(of ip: String) -> String? {
    guard let last = ip.split(separator: ".").last, let n = Int(last) else { return nil }
    return ["PL", "DE", "US", nil][n % 4]
}

// MARK: Random worlds

private struct Seeded: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 { state = state &* 6364136223846793005 &+ 1442695040888963407; return state >> 1 | state << 63 }
    mutating func uuid() -> UUID { UUID(uuid: withUnsafeBytes(of: (next(), next())) { $0.load(as: uuid_t.self) }) }
    mutating func pick<T>(_ items: [T]) -> T { items[Int(next() % UInt64(items.count))] }
    mutating func chance(_ percent: UInt64) -> Bool { next() % 100 < percent }
}

private enum World {
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    static let slack = AppIdentity(name: "Slack", bundleID: "com.tinyspeck.slackmacgap", path: "/Applications/Slack.app/Contents/MacOS/Slack",
                                   helperBundleID: nil, signing: .developer("Slack", team: "BQR82RBBHL"))
    static let slackHelper = AppIdentity(name: "Slack Helper", bundleID: "com.tinyspeck.slackmacgap.helper", path: "/Applications/Slack.app/Contents/Helpers/Helper",
                                         helperBundleID: "com.tinyspeck.slackmacgap", signing: .developer("Slack", team: "BQR82RBBHL"))
    static let safari = AppIdentity(name: "Safari", bundleID: "com.apple.Safari", path: "/Applications/Safari.app/Contents/MacOS/Safari", signing: .apple)
    static let chrome = AppIdentity(name: "Google Chrome Helper", bundleID: "com.google.Chrome.helper", path: "/Applications/Google Chrome.app/Contents/Helper",
                                    signing: .developer("Google", team: "EQHXZ8M8AV"))
    static let node = AppIdentity(name: "node", path: "/opt/homebrew/bin/node", signing: CodeSigning(kind: .adHoc, cdhash: "aa11"))
    static let nodeRebuilt = AppIdentity(name: "node", path: "/opt/homebrew/bin/node", signing: CodeSigning(kind: .adHoc, cdhash: "bb22"))
    static let trustd = AppIdentity(name: "trustd", path: "/usr/libexec/trustd", signing: .apple)
    static let configd = AppIdentity(name: "configd", path: "/usr/libexec/configd", signing: .apple)
    static let tool = AppIdentity(name: "gh", bundleID: "com.github.gh", path: "/Applications/GitHub.app/Contents/Resources/gh", signing: .developer("GitHub", team: "VEKTX9H2N7"),
                                  containerBundleID: "com.github.GitHubClient")
    static let forged = AppIdentity(name: "Forged", bundleID: "com.apple.Safari", path: "/tmp/forged", signing: .adHoc)
    static let apps = [slack, slackHelper, safari, chrome, node, nodeRebuilt, trustd, configd, tool, forged]

    static let hosts: [String?] = ["wss-primary.slack.com", "a.b.example.org", "example.org", "www.Example.NET.", "tracker.co.uk", "ads.bad.example",
                                   "h1.ads1.example", "cdn7.track7.example", "login.apple.com", nil, "bad.example.com", "10.0.0.5"]
    static let ips = ["203.0.113.24", "10.0.0.5", "192.168.1.9", "198.51.100.7", "224.0.0.251", "127.0.0.1", "::1", "2001:db8::7", "fd00::1", "203.0.113.130", nil]

    static func appRefs(_ rng: inout Seeded) -> AppRef {
        switch rng.next() % 8 {
        case 0: AppRef(name: "Slack", bundleID: "com.tinyspeck.slackmacgap", teamID: "BQR82RBBHL")
        case 1: AppRef(name: "Slack", bundleID: "com.tinyspeck.slackmacgap")
        case 2: AppRef(name: "Safari", bundleID: "com.apple.Safari")
        case 3: AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path)
        case 4: AppRef(name: "node", path: "/opt/homebrew/bin/node", identifyBy: .path, pinnedHash: "aa11")
        case 5: AppRef(name: "GitHub", bundleID: "com.github.GitHubClient", teamID: "VEKTX9H2N7")
        case 6: AppRef(name: "trustd", path: "/usr/libexec/trustd", identifyBy: .path)
        default: AppRef(name: "none", bundleID: nil)
        }
    }

    static func server(_ rng: inout Seeded, groups: [HostGroup]) -> ServerMatcher {
        switch rng.next() % 9 {
        case 0, 1: .any
        case 2: .host(rng.pick(["wss-primary.slack.com", "www.example.net", "ads.bad.example"]))
        case 3: .domain(rng.pick(["example.org", "slack.com", "co.uk", "example", "apple.com"]))
        case 4: .cidr(CIDR(rng.pick(["10.0.0.0/8", "203.0.113.0/24", "203.0.113.24/32", "2001:db8::/32", "192.168.0.0/16", "0.0.0.0/0"]))!)
        case 5: groups.isEmpty ? .any : .group(rng.pick(groups).id)
        case 6: .domain("slack.com")
        default: .host("example.org")
        }
    }

    static func world(seed: UInt64) -> (RuleEngine.Configuration, [Rule]) {
        var rng = Seeded(state: seed)
        let groups = [RuleGroup(id: rng.uuid(), name: "A"), RuleGroup(id: rng.uuid(), name: "B"), RuleGroup(id: rng.uuid(), name: "Off", isEnabled: false)]
        let hostGroups = [HostGroup(id: rng.uuid(), name: "H", entries: ["example.org", "*.slack.com", "10.0.0.0/8", "198.51.100.1-9"]),
                          HostGroup(id: rng.uuid(), name: "G", entries: ["www.example.net", "2001:db8::/32"])]
        let portGroups = [PortGroup(id: rng.uuid(), name: "P", entries: ["https", "8000-8100", "tcp:22"]), PortGroup(id: rng.uuid(), name: "Q", entries: ["udp:53"])]
        let appGroups = [AppGroup(id: rng.uuid(), name: "AG", members: [appRefs(&rng), appRefs(&rng)])]
        var rules: [Rule] = []
        for _ in 0..<Int(rng.next() % 90) + 5 {
            let port: PortMatcher = switch rng.next() % 6 {
            case 0: .single(443)
            case 1: .range(8000, 8100)
            case 2: .group(rng.pick(portGroups).id)
            case 3: .single(53)
            default: .any
            }
            let app: AppMatcher = switch rng.next() % 6 {
            case 0, 1: .any
            case 2: .group(appGroups[0].id)
            case 3: .appleServices
            default: .app(appRefs(&rng))
            }
            let interface: InterfaceMatcher = rng.chance(10) ? .kind(.vpn) : rng.chance(10) ? .named("en0") : .any
            let geo: GeoMatcher = rng.chance(10) ? .countries(["pl", "DE"]) : rng.chance(8) ? .except(["US"]) : .any
            let cond = RuleCondition(app: app, server: server(&rng, groups: hostGroups), port: port,
                                     transport: rng.pick([.any, .any, .tcp, .udp, .icmp]), direction: rng.pick([.outgoing, .outgoing, .incoming, .both]),
                                     interface: interface, geo: geo)
            let group = rng.chance(10) ? groups[2] : rng.pick([groups[0], groups[1]])
            var rule = Rule(id: rng.uuid(), action: rng.pick([.allow, .deny, .ask, .allow, .deny, .pass]), condition: cond, isEnabled: !rng.chance(8),
                            createdAt: t0.addingTimeInterval(Double(rng.next() % 5)), groupID: group.id, isPriority: rng.chance(5))
            if rng.chance(8) { rule.lifetime = .until(t0.addingTimeInterval(rng.chance(50) ? -10 : 10)) }
            rules.append(rule)
        }
        let lines = ["ads.bad.example", "*.bad.example", "h1.ads1.example", "*.track7.example", "203.0.113.130", "203.0.113.0/25", "https://bad.example.com/x/y?z=1",
                     "https://198.51.100.7/evil", "example.org", "*.slack.com", "10.0.0.5"]
        let lists = (0..<Int(rng.next() % 3)).map { i in
            Blocklist(name: "L\(i)", source: .imported(path: "/tmp/\(i)"), isEnabled: !rng.chance(10),
                      entries: lines.filter { _ in rng.chance(55) }.compactMap(BlocklistEntry.init), scope: rng.chance(30) ? .browsersOnly : .allApps)
        }
        var profile: Profile?
        if rng.chance(35) {
            profile = Profile(name: "P", incomingDefault: rng.pick([.allow, .deny]), enabledGroupIDs: Set(groups.filter { _ in rng.chance(70) }.map(\.id)),
                              enabledBlocklistIDs: Set(lists.filter { _ in rng.chance(70) }.map(\.id)))
        }
        var order: [UUID]?
        if rng.chance(30) { order = (rules.map(\.id) + lists.map(\.id)).filter { _ in rng.chance(90) }.shuffled(using: &rng) }
        let config = RuleEngine.Configuration(
            rules: rules, groups: groups, blocklists: lists, appGroups: appGroups, profile: profile, mode: rng.pick([.alert, .silentAllow, .silentDeny]),
            filterEnabled: !rng.chance(3), allowIncomingFromLocalNetwork: !rng.chance(20),
            pause: rng.chance(8) ? FilterPause(until: rng.chance(50) ? nil : t0.addingTimeInterval(rng.chance(50) ? -5 : 5), bootTime: t0) : nil,
            lockdown: rng.chance(8), monitorOnly: rng.chance(10), order: order, hostGroups: hostGroups, portGroups: portGroups)
        return (config, rules)
    }

    static func requests(seed: UInt64, count: Int) -> [ConnectionRequest] {
        var rng = Seeded(state: seed &* 31 &+ 7)
        return (0..<count).map { _ in
            let app = rng.pick(apps)
            let isDHCP = app.path == "/usr/libexec/configd"
            return ConnectionRequest(app: app, host: rng.pick(hosts), ip: rng.pick(ips), port: isDHCP ? rng.pick([67, 547, 443]) : rng.pick([443, 443, 22, 53, 8050, 80, 9000]),
                                     transport: isDHCP ? .udp : rng.pick([.tcp, .tcp, .udp, .quic, .icmp]), direction: rng.chance(25) ? .incoming : .outgoing,
                                     interface: rng.pick([.wifi, .ethernet, NetworkInterface(name: "utun3", kind: .vpn), .loopback]),
                                     onLocalSubnet: rng.chance(15), localPort: rng.chance(70) ? rng.pick([443, 22, 8050, 53]) : nil)
        }
    }
}

// MARK: Tests

private func footprintMB() -> Double {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
    let status = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
    }
    return status == KERN_SUCCESS ? Double(info.phys_footprint) / 1_048_576 : 0
}

/// What the process has used so far, as the kernel counts it: instructions, cycles and energy (nanojoules).
private struct Usage {
    var instructions: UInt64, cycles: UInt64, energy: UInt64, user: UInt64
    static func now() -> Usage {
        var info = rusage_info_v6()
        _ = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V6, $0) }
        }
        return Usage(instructions: info.ri_instructions, cycles: info.ri_cycles, energy: info.ri_energy_nj, user: info.ri_user_time)
    }
    static func - (l: Usage, r: Usage) -> Usage { Usage(instructions: l.instructions - r.instructions, cycles: l.cycles - r.cycles, energy: l.energy - r.energy, user: l.user - r.user) }
}

@Suite("Rust rule engine", .enabled(if: rustLibrary != nil), .serialized) struct RustEngineComparison {
    @Test func theRustEngineDecidesAsTheSwiftEngineDoes() throws {
        var compared = 0, differences: [String] = []
        for seed in 1...300 as ClosedRange<UInt64> {
            let (config, _) = World.world(seed: seed)
            let swift = RuleEngine(config, countryLookup: country(of:), useRust: false)
            let rust = RuleEngine(config, countryLookup: country(of:), useRust: true)
            try #require(rust.rust != nil)
            for request in World.requests(seed: seed, count: 150) {
                let a = swift.evaluate(request, now: World.t0), b = rust.evaluate(request, now: World.t0)
                compared += 1
                if a != b && differences.count < 8 {
                    differences.append("seed \(seed): \(request.app.name) \(request.host ?? "-") \(request.ip ?? "-"):\(request.port) \(request.transport) \(request.direction)\n  swift \(a)\n  rust  \(b)")
                }
                let extraA = swift.extraRules(for: request, now: World.t0).map(\.id), extraB = rust.extraRules(for: request, now: World.t0).map(\.id)
                if extraA != extraB && differences.count < 8 { differences.append("seed \(seed): extra rules differ for \(request.app.name) \(request.host ?? "-")") }
            }
        }
        print("== compared \(compared) verdicts, reasons included, \(differences.count) differences")
        #expect(differences.isEmpty, Comment(rawValue: differences.joined(separator: "\n")))
        #expect(compared == 45_000)
    }

    @Test func timing() throws {
        let clock = ContinuousClock()
        func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15 }
        func scenario(_ label: String, rules: Int, blocklist: Int) throws {
            let config = RuleEngine.Configuration(rules: BenchWorld.rules(rules), groups: [Fx.group], blocklists: blocklist > 0 ? [BenchWorld.blocklist(blocklist)] : [])
            var swift: RuleEngine!, rust: RuleEngine!
            let swiftBuild = clock.measure { swift = RuleEngine(config, useRust: false) }
            let rustBuild = clock.measure { rust = RuleEngine(config, useRust: true) }
            print(String(format: "== %@: %d rules, %d blocklist entries. Build: Swift %.1f ms, Rust %.1f ms", label, rules, blocklist, ms(swiftBuild), ms(rustBuild)))
            for (name, request) in BenchWorld.requests {
                precondition(swift.evaluate(request, now: Fx.t0) == rust.evaluate(request, now: Fx.t0))
                for _ in 0..<2_000 { _ = swift.evaluate(request, now: Fx.t0); _ = rust.evaluate(request, now: Fx.t0) }
                let n = 50_000
                var sink = 0
                let a = clock.measure { for _ in 0..<n { sink &+= swift.evaluate(request, now: Fx.t0).action == .deny ? 1 : 0 } }
                let b = clock.measure { for _ in 0..<n { sink &+= rust.evaluate(request, now: Fx.t0).action == .deny ? 1 : 0 } }
                let (s, r) = (ms(a) * 1e6 / Double(n), ms(b) * 1e6 / Double(n))
                print(String(format: "   %-28@ Swift %8.0f ns   Rust %8.0f ns   (%.1fx) %d", name as NSString, s, r, s / r, sink))
            }
        }
        try scenario("typical", rules: 198, blocklist: 0)
        try scenario("heavy rules", rules: 2_000, blocklist: 0)
        try scenario("very heavy rules", rules: 10_000, blocklist: 0)
        try scenario("typical + 100k blocklist", rules: 198, blocklist: 100_000)
        try scenario("typical + 400k blocklist", rules: 198, blocklist: 400_000)
    }

    /// The same work in each engine, as the kernel counts it: this is what the battery sees.
    @Test func cpuAndEnergy() {
        let config = RuleEngine.Configuration(rules: BenchWorld.rules(198), groups: [Fx.group], blocklists: [BenchWorld.blocklist(400_000)])
        let requests = BenchWorld.requests.map(\.1)
        for (label, useRust) in [("Swift", false), ("Rust ", true)] {
            let engine = RuleEngine(config, useRust: useRust)
            var sink = 0
            for _ in 0..<20_000 { for r in requests { sink &+= engine.evaluate(r, now: Fx.t0).action == .deny ? 1 : 0 } }
            let n = 1_000_000
            let before = Usage.now()
            for i in 0..<n { sink &+= engine.evaluate(requests[i & 3], now: Fx.t0).action == .deny ? 1 : 0 }
            let used = Usage.now() - before
            print(String(format: "== %@ %d decisions: %.0f instructions, %.0f cycles, %.0f nJ per decision, %.2f s CPU (%d)", label, n,
                         Double(used.instructions) / Double(n), Double(used.cycles) / Double(n), Double(used.energy) / Double(n), Double(used.user) / 1e9 * (Double(timebase().numer) / Double(timebase().denom)), sink))
        }
    }

    private func timebase() -> mach_timebase_info_data_t { var t = mach_timebase_info_data_t(); mach_timebase_info(&t); return t }

    /// What a loaded list costs in memory. Run once per engine, each in its own process, so one does not reuse the other's pages:
    /// `EGRON_MEMORY_MODE=swift` or `rust`.
    @Test(.enabled(if: ProcessInfo.processInfo.environment["EGRON_MEMORY_MODE"] != nil)) func memory() {
        let useRust = ProcessInfo.processInfo.environment["EGRON_MEMORY_MODE"] == "rust"
        let config = RuleEngine.Configuration(rules: BenchWorld.rules(198), groups: [Fx.group], blocklists: [BenchWorld.blocklist(400_000)])
        let before = footprintMB()
        let engine = RuleEngine(config, useRust: useRust)
        let built = footprintMB()
        var sink = 0
        for i in 0..<200_000 { sink &+= engine.evaluate(BenchWorld.requests[i & 3].1, now: Fx.t0).action == .deny ? 1 : 0 }
        let used = footprintMB()
        var info = rusage_info_v6()
        _ = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V6, $0) } }
        print(String(format: "== %@ 400k entries: entries held by the caller %.0f MB; engine +%.1f MB, +%.1f MB after use; process peak %.0f MB (%d)",
                     useRust ? "Rust " : "Swift", before, built - before, used - before, Double(info.ri_lifetime_max_phys_footprint) / 1_048_576, sink))
    }
}

/// The same worlds as `RuleEngineBenchmark`.
private enum BenchWorld {
    static let apps = [Fx.slack, Fx.safari, Fx.node] + (0..<40).map {
        AppIdentity(name: "App\($0)", bundleID: "com.example.app\($0)", path: "/Applications/App\($0).app/Contents/MacOS/App\($0)", signing: .adHoc)
    }
    static func rules(_ count: Int) -> [Rule] {
        (0..<count).map { i in
            let app = apps[i % apps.count]
            switch i % 5 {
            case 0: return Fx.rule(i % 2 == 0 ? .allow : .deny, app: .app(AppRef(name: app.name, bundleID: app.bundleID)), server: .domain("svc\(i).example.com"), port: .single(443))
            case 1: return Fx.rule(.deny, server: .host("host\(i).tracker\(i % 97).net"))
            case 2: return Fx.rule(.allow, app: .app(AppRef(name: app.name, bundleID: app.bundleID)), port: .range(8000, 8100))
            case 3: return Fx.rule(.deny, server: .cidr(CIDR("10.\(i % 250).\(i % 200).0/24")!))
            default: return Fx.rule(.allow, app: .app(AppRef(name: app.name, bundleID: app.bundleID)), server: .domain("api\(i).example.org"))
            }
        }
    }
    static func blocklist(_ count: Int) -> Blocklist {
        var list = Fx.blocklist([])
        list.entries = (0..<count).compactMap { i in
            BlocklistEntry(i % 4 == 0 ? "*.cdn\(i).track\(i % 20_000).example" : "h\(i).ads\(i % 30_000).example\(i % 7).com")
        }
        return list
    }
    static let requests: [(String, ConnectionRequest)] = [
        ("no rule matches (default)", Fx.req(Fx.safari, host: "www.example.net", ip: "198.51.100.7", port: 443)),
        ("a domain rule matches", Fx.req(apps[3], host: "x.svc5.example.com", ip: "198.51.100.8", port: 443)),
        ("a blocklist entry matches", Fx.req(Fx.safari, host: "h3999.ads3999.example2.com", ip: "198.51.100.9", port: 443)),
        ("CIDR rule matches", Fx.req(Fx.node, host: nil, ip: "10.3.3.9", port: 80)),
    ]
}
