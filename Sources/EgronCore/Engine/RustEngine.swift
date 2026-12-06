import Darwin
import Foundation

/// The rule engine written in Rust (`rust/egron-engine`), loaded at run time. `RuleEngine` hands its decisions to it when
/// the library is found next to the program (`Contents/Frameworks/libegron_engine.dylib`) or named by `EGRON_RUST_DYLIB`,
/// and decides in Swift otherwise. `EGRON_ENGINE=swift` turns it off.
struct RustLibrary: Sendable {
    typealias BlocklistBegin = @convention(c) () -> OpaquePointer?
    typealias BlocklistReserve = @convention(c) (OpaquePointer, Int, Int) -> Void
    typealias BlocklistAdd = @convention(c) (OpaquePointer, UnsafePointer<UInt8>, Int) -> Bool
    typealias BlocklistFinish = @convention(c) (OpaquePointer) -> OpaquePointer?
    typealias BlocklistFree = @convention(c) (OpaquePointer?) -> Void
    typealias EngineNew = @convention(c) (UnsafePointer<UInt8>, Int, OpaquePointer?) -> OpaquePointer?
    typealias EngineFree = @convention(c) (OpaquePointer?) -> Void
    typealias Evaluate = @convention(c) (OpaquePointer, UnsafeRawPointer, Int, Double, UInt32, UnsafeMutableRawPointer) -> Bool
    let blocklistBegin: BlocklistBegin, blocklistReserve: BlocklistReserve, blocklistAdd: BlocklistAdd, blocklistFinish: BlocklistFinish
    let blocklistFree: BlocklistFree, engineNew: EngineNew, engineFree: EngineFree, evaluate: Evaluate

    static let shared: RustLibrary? = {
        let environment = ProcessInfo.processInfo.environment
        guard environment["EGRON_ENGINE"] != "swift" else { return nil }
        let candidates = [environment["EGRON_RUST_DYLIB"], Bundle.main.privateFrameworksURL?.appendingPathComponent("libegron_engine.dylib").path]
        for case let path? in candidates {
            if let handle = dlopen(path, RTLD_NOW), let library = RustLibrary(handle: handle) { return library }
        }
        return nil
    }()

    private init?(handle: UnsafeMutableRawPointer) {
        func symbol<T>(_ name: String, as _: T.Type) -> T? { dlsym(handle, name).map { unsafeBitCast($0, to: T.self) } }
        guard let a = symbol("ee_blocklist_begin", as: BlocklistBegin.self), let b = symbol("ee_blocklist_free", as: BlocklistFree.self),
              let f = symbol("ee_blocklist_reserve", as: BlocklistReserve.self), let g = symbol("ee_blocklist_add", as: BlocklistAdd.self),
              let h = symbol("ee_blocklist_finish", as: BlocklistFinish.self),
              let c = symbol("ee_engine_new", as: EngineNew.self), let d = symbol("ee_engine_free", as: EngineFree.self),
              let e = symbol("ee_evaluate", as: Evaluate.self) else { return nil }
        blocklistBegin = a; blocklistFree = b; blocklistReserve = f; blocklistAdd = g; blocklistFinish = h; engineNew = c; engineFree = d; evaluate = e
    }
}

/// The active blocklists, parsed by the Rust side once and shared by every engine built while they do not change.
final class RustBlocklist: @unchecked Sendable {
    let library: RustLibrary
    let handle: OpaquePointer

    init?(_ library: RustLibrary, lists: [Blocklist]) {
        self.library = library
        guard let builder = library.blocklistBegin() else { return nil }
        var bytes = 0, count = 0
        for list in lists {
            count += list.entries.count + 1
            for entry in list.entries { bytes += entry.value.utf8.count }
        }
        library.blocklistReserve(builder, bytes, count)
        // In pieces, so the text never exists whole on this side.
        var piece = ""
        piece.reserveCapacity(1 << 20)
        func send() -> Bool {
            defer { piece.removeAll(keepingCapacity: true) }
            return piece.withUTF8 { buffer in buffer.baseAddress.map { library.blocklistAdd(builder, $0, buffer.count) } ?? true }
        }
        for list in lists {
            piece += "L\(list.id.uuidString)\n"
            for entry in list.entries {
                switch entry.kind {
                case .host: piece += "h"
                case .domain: piece += "d"
                case .ip: piece += "i"
                case .cidr: piece += "c"
                case .url: piece += "u"
                }
                piece += entry.value
                piece += "\n"
                if piece.utf8.count >= 1 << 20, !send() { return nil }
            }
        }
        guard send(), let made = library.blocklistFinish(builder) else { return nil }
        handle = made
    }

    deinit { library.blocklistFree(handle) }
}

/// What the Rust side decided, before the reasons are written.
struct RustDecision {
    var action: RuleAction
    var source: UInt8
    var mode: OperatingMode
    var would: RuleAction?
    var rule: Int?
    var list: UUID
    var entry: String?
}

final class RustEngine: @unchecked Sendable {
    private let library: RustLibrary
    private let handle: OpaquePointer
    let blocklist: RustBlocklist?
    /// Some rule has a country condition, so a decision needs the country of the address.
    let usesGeo: Bool

    init?(_ library: RustLibrary, configuration: RuleEngine.Configuration, blocklist: RustBlocklist?) {
        self.library = library
        self.blocklist = blocklist
        usesGeo = configuration.rules.contains { $0.condition.geo != .any }
        guard let json = try? JSONEncoder().encode(RustConfiguration(configuration)) else { return nil }
        let made = json.withUnsafeBytes { library.engineNew($0.bindMemory(to: UInt8.self).baseAddress!, json.count, blocklist?.handle) }
        guard let made else { return nil }
        handle = made
    }

    deinit { library.engineFree(handle) }

    /// - Parameter monitoring: false reads what the rules decide, whatever the monitoring mode.
    func decide(_ r: ConnectionRequest, country: String?, now: Date, monitoring: Bool = true) -> RustDecision? {
        func width(_ text: String?) -> Int { 2 + (text?.utf8.count ?? 0) }
        let size = 10 + width(r.app.name) + width(r.app.bundleID) + width(r.app.helperBundleID) + width(r.app.containerBundleID)
            + width(r.app.path) + width(r.app.signing.teamID) + width(r.app.signing.cdhash) + width(r.host) + width(r.ip)
            + width(r.interface.name) + width(country)
        return withUnsafeTemporaryAllocation(byteCount: size, alignment: 8) { buffer -> RustDecision? in
            let base = buffer.baseAddress!
            var at = 0
            func put(_ v: UInt8) { base.storeBytes(of: v, toByteOffset: at, as: UInt8.self); at += 1 }
            func put(_ v: UInt16) { base.storeBytes(of: v.littleEndian, toByteOffset: at, as: UInt16.self); at += 2 }
            put(UInt8(r.app.signing.kind == .developerID ? 0 : r.app.signing.kind == .appleSystem ? 1 : r.app.signing.kind == .adHoc ? 2 : 3))
            put(UInt8(r.transport == .tcp ? 0 : r.transport == .udp ? 1 : r.transport == .quic ? 2 : 3))
            put(UInt8(r.direction == .incoming ? 1 : 0))
            put(UInt8(r.interface.kind == .wifi ? 0 : r.interface.kind == .ethernet ? 1 : r.interface.kind == .vpn ? 2 : r.interface.kind == .loopback ? 3 : 4))
            put(UInt8(r.onLocalSubnet ? 1 : 0))
            put(UInt8(r.localPort == nil ? 0 : 1))
            put(r.port)
            put(r.localPort ?? 0)
            func put(_ text: String?) {
                guard let text else { put(UInt16(0xFFFF)); return }
                let length = text.utf8.count
                put(UInt16(length))
                if length > 0 {
                    let copied: Void? = text.utf8.withContiguousStorageIfAvailable { _ = memcpy(base + at, $0.baseAddress!, length) }
                    if copied == nil { for byte in text.utf8 { put(byte) }; at -= length }
                    at += length
                }
            }
            put(r.app.name); put(r.app.bundleID); put(r.app.helperBundleID); put(r.app.containerBundleID); put(r.app.path)
            put(r.app.signing.teamID); put(r.app.signing.cdhash); put(r.host); put(r.ip); put(r.interface.name); put(country)
            return withUnsafeTemporaryAllocation(byteCount: 48, alignment: 8) { out -> RustDecision? in
                guard library.evaluate(handle, base, size, now.timeIntervalSince1970, monitoring ? 0 : 1, out.baseAddress!) else { return nil }
                let o = out.baseAddress!
                let actions: [RuleAction] = [.allow, .deny, .ask, .pass]
                let wouldCode = o.load(fromByteOffset: 3, as: UInt8.self)
                let rule = o.load(fromByteOffset: 4, as: UInt32.self)
                let source = o.load(fromByteOffset: 1, as: UInt8.self)
                var list = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
                var entry: String?
                if source == 1 {
                    list = UUID(uuid: o.loadUnaligned(fromByteOffset: 8, as: uuid_t.self))
                    let pointer = o.load(fromByteOffset: 24, as: UnsafePointer<UInt8>?.self)
                    entry = pointer.map { String(decoding: UnsafeBufferPointer(start: $0, count: Int(o.load(fromByteOffset: 32, as: UInt32.self))), as: UTF8.self) }
                }
                return RustDecision(action: actions[Int(o.load(as: UInt8.self))], source: source,
                                    mode: [.alert, .silentAllow, .silentDeny][Int(o.load(fromByteOffset: 2, as: UInt8.self))],
                                    would: wouldCode == 255 ? nil : actions[Int(wouldCode)], rule: rule == .max ? nil : Int(rule), list: list, entry: entry)
            }
        }
    }
}

// MARK: Configuration for the Rust side

private struct RustAppRef: Encodable {
    var bundleId: String?, teamId: String?, path: String?, byPath: Bool, pinnedHash: String?
    init(_ r: AppRef) { bundleId = r.bundleID; teamId = r.teamID; path = r.path; byPath = r.identifyBy == .path; pinnedHash = r.pinnedHash }
}

private struct RustMatcher: Encodable {
    var kind: String, value: String? = nil, a: UInt16 = 0, b: UInt16 = 0, app: RustAppRef? = nil, codes: [String] = []

    static func app(_ m: AppMatcher) -> RustMatcher {
        switch m {
        case .any: RustMatcher(kind: "any")
        case .app(let r): RustMatcher(kind: "app", app: RustAppRef(r))
        case .group(let id): RustMatcher(kind: "group", value: id.uuidString)
        case .appleServices: RustMatcher(kind: "appleServices")
        }
    }
    static func server(_ m: ServerMatcher) -> RustMatcher {
        switch m {
        case .any: RustMatcher(kind: "any")
        case .host(let h): RustMatcher(kind: "host", value: h)
        case .domain(let d): RustMatcher(kind: "domain", value: d)
        case .cidr(let c): RustMatcher(kind: "cidr", value: c.description)
        case .group(let id): RustMatcher(kind: "group", value: id.uuidString)
        }
    }
    static func port(_ m: PortMatcher) -> RustMatcher {
        switch m {
        case .any: RustMatcher(kind: "any")
        case .single(let p): RustMatcher(kind: "single", a: p)
        case .range(let a, let b): RustMatcher(kind: "range", a: a, b: b)
        case .group: RustMatcher(kind: "group")
        }
    }
    static func interface(_ m: InterfaceMatcher) -> RustMatcher {
        switch m {
        case .any: RustMatcher(kind: "any")
        case .kind(let k): RustMatcher(kind: "kind", value: k.rawValue)
        case .named(let n): RustMatcher(kind: "named", value: n)
        }
    }
    static func geo(_ m: GeoMatcher) -> RustMatcher {
        switch m {
        case .any: RustMatcher(kind: "any")
        case .countries(let l): RustMatcher(kind: "countries", codes: l)
        case .except(let l): RustMatcher(kind: "except", codes: l)
        }
    }
}

private struct RustRule: Encodable {
    var id: String, action: String, app: RustMatcher, server: RustMatcher, port: RustMatcher, transport: String, direction: String
    var interface: RustMatcher, geo: RustMatcher, enabled: Bool, createdAt: Double, until: Double?, groupId: String, priority: Bool
    init(_ r: Rule) {
        id = r.id.uuidString; action = r.action.rawValue; app = .app(r.condition.app); server = .server(r.condition.server)
        port = .port(r.condition.port); transport = r.condition.transport.rawValue; direction = r.condition.direction.rawValue
        interface = .interface(r.condition.interface); geo = .geo(r.condition.geo); enabled = r.isEnabled
        createdAt = r.createdAt.timeIntervalSince1970
        if case .until(let d) = r.lifetime { until = d.timeIntervalSince1970 }
        groupId = r.groupID.uuidString; priority = r.isPriority
    }
}

private struct RustConfiguration: Encodable {
    struct Group: Encodable { var id: String, enabled: Bool }
    struct List: Encodable { var id: String, browsersOnly: Bool }
    struct AppGroupJ: Encodable { var id: String, members: [RustAppRef] }
    struct HostGroupJ: Encodable { var id: String, matchers: [RustMatcher] }
    struct ProfileJ: Encodable { var enabledGroupIds: [String], incomingDeny: Bool }
    struct PauseJ: Encodable { var until: Double? }
    var rules: [RustRule], groups: [Group], blocklists: [List], appGroups: [AppGroupJ], profile: ProfileJ?, mode: String
    var filterEnabled: Bool, allowIncomingFromLocalNetwork: Bool, pause: PauseJ?, lockdown: Bool, monitorOnly: Bool
    var order: [String]?, hostGroups: [HostGroupJ]

    init(_ c: RuleEngine.Configuration) {
        rules = c.rules.map(RustRule.init)   // port groups are already read as one rule per entry
        groups = c.groups.map { Group(id: $0.id.uuidString, enabled: $0.isEnabled) }
        blocklists = c.blocklists.map { List(id: $0.id.uuidString, browsersOnly: $0.scope == .browsersOnly) }
        appGroups = c.appGroups.map { AppGroupJ(id: $0.id.uuidString, members: $0.members.map(RustAppRef.init)) }
        profile = c.profile.map { ProfileJ(enabledGroupIds: $0.enabledGroupIDs.map(\.uuidString), incomingDeny: $0.incomingDefault == .deny) }
        mode = c.mode.rawValue; filterEnabled = c.filterEnabled; allowIncomingFromLocalNetwork = c.allowIncomingFromLocalNetwork
        pause = c.pause.map { PauseJ(until: $0.until?.timeIntervalSince1970) }
        lockdown = c.lockdown; monitorOnly = c.monitorOnly; order = c.order?.map(\.uuidString)
        hostGroups = c.hostGroups.map { HostGroupJ(id: $0.id.uuidString, matchers: $0.matchers.map(RustMatcher.server)) }
    }
}
