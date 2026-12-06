import Darwin
import Foundation
import Testing
@testable import EgronCore

/// The Rust port of the rule engine (`rust/egron-engine`) against `RuleEngine`: the same decisions, and the same timing.
/// Off unless `EGRON_RUST_DYLIB` names `libegron_engine.dylib`. For the timings build release:
/// `EGRON_RUST_DYLIB=$PWD/rust/egron-engine/target/release/libegron_engine.dylib swift test -c release -Xswiftc -enable-testing --filter RustEngineComparison`
private let rustLibrary = ProcessInfo.processInfo.environment["EGRON_RUST_DYLIB"]

// MARK: Bridge

private struct RustLibrary {
    typealias EngineNew = @convention(c) (UnsafePointer<UInt8>, Int) -> OpaquePointer?
    typealias Free = @convention(c) (OpaquePointer?) -> Void
    typealias Evaluate = @convention(c) (OpaquePointer, OpaquePointer, Double, UnsafeMutableRawPointer) -> Void
    let engineNew: EngineNew, engineFree: Free, requestNew: EngineNew, requestFree: Free, evaluate: Evaluate

    init?(path: String) {
        guard let handle = dlopen(path, RTLD_NOW) else { return nil }
        func symbol<T>(_ name: String, as _: T.Type) -> T { unsafeBitCast(dlsym(handle, name)!, to: T.self) }
        engineNew = symbol("ee_engine_new", as: EngineNew.self); engineFree = symbol("ee_engine_free", as: Free.self)
        requestNew = symbol("ee_request_new", as: EngineNew.self); requestFree = symbol("ee_request_free", as: Free.self)
        evaluate = symbol("ee_evaluate", as: Evaluate.self)
    }
}

private struct AppRefJ: Encodable {
    var bundleId: String?, teamId: String?, path: String?, byPath: Bool, pinnedHash: String?
    init(_ r: AppRef) { bundleId = r.bundleID; teamId = r.teamID; path = r.path; byPath = r.identifyBy == .path; pinnedHash = r.pinnedHash }
}

private struct MatcherJ: Encodable {
    var kind: String, value: String? = nil, a: UInt16 = 0, b: UInt16 = 0, app: AppRefJ? = nil, codes: [String] = []

    static func app(_ m: AppMatcher) -> MatcherJ {
        switch m {
        case .any: MatcherJ(kind: "any")
        case .app(let r): MatcherJ(kind: "app", app: AppRefJ(r))
        case .group(let id): MatcherJ(kind: "group", value: id.uuidString)
        case .appleServices: MatcherJ(kind: "appleServices")
        }
    }
    static func server(_ m: ServerMatcher) -> MatcherJ {
        switch m {
        case .any: MatcherJ(kind: "any")
        case .host(let h): MatcherJ(kind: "host", value: h)
        case .domain(let d): MatcherJ(kind: "domain", value: d)
        case .cidr(let c): MatcherJ(kind: "cidr", value: c.description)
        case .group(let id): MatcherJ(kind: "group", value: id.uuidString)
        }
    }
    static func port(_ m: PortMatcher) -> MatcherJ {
        switch m {
        case .any: MatcherJ(kind: "any")
        case .single(let p): MatcherJ(kind: "single", a: p)
        case .range(let a, let b): MatcherJ(kind: "range", a: a, b: b)
        case .group: MatcherJ(kind: "group")
        }
    }
    static func interface(_ m: InterfaceMatcher) -> MatcherJ {
        switch m {
        case .any: MatcherJ(kind: "any")
        case .kind(let k): MatcherJ(kind: "kind", value: k.rawValue)
        case .named(let n): MatcherJ(kind: "named", value: n)
        }
    }
    static func geo(_ m: GeoMatcher) -> MatcherJ {
        switch m {
        case .any: MatcherJ(kind: "any")
        case .countries(let l): MatcherJ(kind: "countries", codes: l)
        case .except(let l): MatcherJ(kind: "except", codes: l)
        }
    }
}

private struct RuleJ: Encodable {
    var id: String, action: String, app: MatcherJ, server: MatcherJ, port: MatcherJ, transport: String, direction: String
    var interface: MatcherJ, geo: MatcherJ, enabled: Bool, createdAt: Double, until: Double?, groupId: String, priority: Bool
    init(_ r: Rule) {
        id = r.id.uuidString; action = r.action.rawValue; app = .app(r.condition.app); server = .server(r.condition.server)
        port = .port(r.condition.port); transport = r.condition.transport.rawValue; direction = r.condition.direction.rawValue
        interface = .interface(r.condition.interface); geo = .geo(r.condition.geo); enabled = r.isEnabled
        createdAt = r.createdAt.timeIntervalSince1970
        if case .until(let d) = r.lifetime { until = d.timeIntervalSince1970 }
        groupId = r.groupID.uuidString; priority = r.isPriority
    }
}

private struct ConfigJ: Encodable {
    struct Group: Encodable { var id: String, enabled: Bool }
    struct List: Encodable { struct Entry: Encodable { var kind: String, value: String }
        var id: String, enabled: Bool, browsersOnly: Bool, entries: [Entry] }
    struct AppGroupJ: Encodable { var id: String, members: [AppRefJ] }
    struct HostGroupJ: Encodable { var id: String, matchers: [MatcherJ] }
    struct ProfileJ: Encodable { var enabledGroupIds: [String], enabledBlocklistIds: [String], incomingDeny: Bool }
    struct PauseJ: Encodable { var until: Double? }
    var rules: [RuleJ], groups: [Group], blocklists: [List], appGroups: [AppGroupJ], profile: ProfileJ?, mode: String
    var filterEnabled: Bool, allowIncomingFromLocalNetwork: Bool, pause: PauseJ?, lockdown: Bool, monitorOnly: Bool
    var order: [String]?, hostGroups: [HostGroupJ]

    init(_ engine: RuleEngine) {
        let c = engine.configuration   // port groups already read as one rule per entry
        rules = c.rules.map(RuleJ.init)
        groups = c.groups.map { Group(id: $0.id.uuidString, enabled: $0.isEnabled) }
        blocklists = c.blocklists.map { l in
            List(id: l.id.uuidString, enabled: l.isEnabled, browsersOnly: l.scope == .browsersOnly,
                 entries: l.entries.map { .init(kind: $0.kind.rawValue, value: $0.value) })
        }
        appGroups = c.appGroups.map { AppGroupJ(id: $0.id.uuidString, members: $0.members.map(AppRefJ.init)) }
        profile = c.profile.map { ProfileJ(enabledGroupIds: $0.enabledGroupIDs.map(\.uuidString),
                                           enabledBlocklistIds: $0.enabledBlocklistIDs.map(\.uuidString), incomingDeny: $0.incomingDefault == .deny) }
        mode = c.mode.rawValue; filterEnabled = c.filterEnabled; allowIncomingFromLocalNetwork = c.allowIncomingFromLocalNetwork
        pause = c.pause.map { PauseJ(until: $0.until?.timeIntervalSince1970) }
        lockdown = c.lockdown; monitorOnly = c.monitorOnly; order = c.order?.map(\.uuidString)
        hostGroups = c.hostGroups.map { HostGroupJ(id: $0.id.uuidString, matchers: $0.matchers.map(MatcherJ.server)) }
    }
}

private struct RequestJ: Encodable {
    var name: String, bundleId: String?, helperBundleId: String?, containerBundleId: String?, path: String, signing: String
    var teamId: String?, cdhash: String?, host: String?, ip: String?, port: UInt16, transport: String, direction: String
    var interfaceKind: String, interfaceName: String, onLocalSubnet: Bool, localPort: UInt16?, country: String?
    init(_ r: ConnectionRequest, country: String?) {
        name = r.app.name; bundleId = r.app.bundleID; helperBundleId = r.app.helperBundleID; containerBundleId = r.app.containerBundleID
        path = r.app.path; signing = r.app.signing.kind.rawValue; teamId = r.app.signing.teamID; cdhash = r.app.signing.cdhash
        host = r.host; ip = r.ip; port = r.port; transport = r.transport.rawValue; direction = r.direction.rawValue
        interfaceKind = r.interface.kind.rawValue; interfaceName = r.interface.name; onLocalSubnet = r.onLocalSubnet
        localPort = r.localPort; self.country = country
    }
}

private final class RustEngine {
    let lib: RustLibrary
    let handle: OpaquePointer
    let buffer = UnsafeMutableRawPointer.allocate(byteCount: 64, alignment: 8)

    init?(_ lib: RustLibrary, _ engine: RuleEngine, loadTime: inout Duration) throws {
        self.lib = lib
        let data = try JSONEncoder().encode(ConfigJ(engine))
        var made: OpaquePointer?
        loadTime = try ContinuousClock().measure {
            made = data.withUnsafeBytes { lib.engineNew($0.bindMemory(to: UInt8.self).baseAddress!, data.count) }
        }
        guard let made else { return nil }
        handle = made
    }
    deinit { lib.engineFree(handle); buffer.deallocate() }

    func prepare(_ r: ConnectionRequest, country: String?) throws -> OpaquePointer {
        let data = try JSONEncoder().encode(RequestJ(r, country: country))
        return data.withUnsafeBytes { lib.requestNew($0.bindMemory(to: UInt8.self).baseAddress!, data.count)! }
    }

    func run(_ request: OpaquePointer, now: Date) { lib.evaluate(handle, request, now.timeIntervalSince1970, buffer) }

    /// The last decision as text comparable with `describe(_ verdict:)`.
    var described: String {
        let action = ["allow", "deny", "ask", "pass"][Int(buffer.load(as: UInt8.self))]
        let source = buffer.load(fromByteOffset: 1, as: UInt8.self)
        let mode = ["alert", "silentAllow", "silentDeny"][Int(buffer.load(fromByteOffset: 2, as: UInt8.self))]
        func uuid(_ offset: Int) -> UUID { UUID(uuid: buffer.loadUnaligned(fromByteOffset: offset, as: uuid_t.self)) }
        let text: String
        switch source {
        case 0: text = "rule \(uuid(3))"
        case 1: text = "blocklist \(uuid(19)) \(String(cString: buffer.load(fromByteOffset: 40, as: UnsafePointer<CChar>.self)))"
        case 2: text = "mode \(mode)"
        case 3: text = "incomingDefault"
        case 4: text = "filterDisabled"
        case 5: text = "systemEssential"
        case 6: text = "localNetworkIncoming"
        case 7: text = "paused"
        default: text = "lockdown"
        }
        return "\(action) \(text)"
    }
}

private func describe(_ v: Verdict) -> String {
    let text: String
    switch v.source {
    case .rule(let id): text = "rule \(id)"
    case .blocklist(let id, let entry): text = "blocklist \(id) \(entry)"
    case .modeDefault(let m): text = "mode \(m.rawValue)"
    case .incomingDefault: text = "incomingDefault"
    case .oneTimeDecision: text = "oneTimeDecision"
    case .filterDisabled: text = "filterDisabled"
    case .systemEssential: text = "systemEssential"
    case .localNetworkIncoming: text = "localNetworkIncoming"
    case .paused: text = "paused"
    case .lockdown: text = "lockdown"
    }
    return "\(v.action.rawValue) \(text)"
}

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

    static func world(seed: UInt64) -> (RuleEngine, [Rule]) {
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
        return (RuleEngine(config, countryLookup: country(of:)), rules)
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

@Suite("Rust rule engine", .enabled(if: rustLibrary != nil), .serialized) struct RustEngineComparison {
    @Test func theRustEngineDecidesAsTheSwiftEngineDoes() throws {
        let path = try #require(rustLibrary)
        let lib = try #require(RustLibrary(path: path))
        var compared = 0, differences: [String] = []
        for seed in 1...300 as ClosedRange<UInt64> {
            let (engine, _) = World.world(seed: seed)
            var load = Duration.zero
            let made = try RustEngine(lib, engine, loadTime: &load)
            let rust = try #require(made)
            for request in World.requests(seed: seed, count: 150) {
                let prepared = try rust.prepare(request, country: request.ip.flatMap(country(of:)))
                defer { lib.requestFree(prepared) }
                rust.run(prepared, now: World.t0)
                let swift = describe(engine.evaluate(request, now: World.t0)), other = rust.described
                compared += 1
                if swift != other && differences.count < 8 {
                    differences.append("seed \(seed): \(request.app.name) \(request.host ?? "-") \(request.ip ?? "-"):\(request.port) \(request.transport) \(request.direction)\n  swift \(swift)\n  rust  \(other)")
                }
            }
        }
        print("== compared \(compared) decisions, \(differences.count) differences")
        #expect(differences.isEmpty, Comment(rawValue: differences.joined(separator: "\n")))
        #expect(compared == 45_000)
    }

    @Test func timing() throws {
        let path = try #require(rustLibrary)
        let lib = try #require(RustLibrary(path: path))
        let clock = ContinuousClock()
        func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15 }
        func scenario(_ label: String, rules: Int, blocklist: Int) throws {
            let config = RuleEngine.Configuration(rules: BenchWorld.rules(rules), groups: [Fx.group], blocklists: blocklist > 0 ? [BenchWorld.blocklist(blocklist)] : [])
            var swiftEngine: RuleEngine!
            let swiftBuild = clock.measure { swiftEngine = RuleEngine(config) }
            var load = Duration.zero
            var rust: RustEngine!
            var made: RustEngine?
            let encode = try clock.measure { made = try RustEngine(lib, swiftEngine, loadTime: &load) }
            rust = try #require(made)
            print(String(format: "== %@: %d rules, %d blocklist entries. Swift builds in %.1f ms; Rust: encode+load %.1f ms (Rust side %.1f ms)",
                         label, rules, blocklist, ms(swiftBuild), ms(encode), ms(load)))
            for (name, request) in BenchWorld.requests {
                let prepared = try rust.prepare(request, country: nil)
                defer { lib.requestFree(prepared) }
                for _ in 0..<2_000 { _ = swiftEngine.evaluate(request, now: Fx.t0); rust.run(prepared, now: Fx.t0) }
                let n = 50_000
                var sink = 0
                let swift = clock.measure { for _ in 0..<n { sink &+= swiftEngine.evaluate(request, now: Fx.t0).action == .deny ? 1 : 0 } }
                let other = clock.measure { for _ in 0..<n { rust.run(prepared, now: Fx.t0); sink &+= Int(rust.buffer.load(as: UInt8.self)) } }
                let (s, r) = (ms(swift) * 1e6 / Double(n), ms(other) * 1e6 / Double(n))
                print(String(format: "   %-28@ Swift %8.0f ns   Rust %8.0f ns   (%.1fx) %d", name as NSString, s, r, s / r, sink))
            }
        }
        try scenario("typical", rules: 198, blocklist: 0)
        try scenario("heavy rules", rules: 2_000, blocklist: 0)
        try scenario("very heavy rules", rules: 10_000, blocklist: 0)
        try scenario("typical + 100k blocklist", rules: 198, blocklist: 100_000)
        try scenario("typical + 400k blocklist", rules: 198, blocklist: 400_000)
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

