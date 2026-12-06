import Foundation
import EgronCore

/// Working copy of a rule. User-typed text (server, ports) stays text until `build` turns it into a rule or into
/// readable errors, never a silent fallback.
struct RuleDraft {
    enum AppKind: Hashable { case any, app, group, appleServices }
    enum ServerKind: Hashable { case any, domain, host, address, group }
    enum PortKind: Hashable { case any, single, range, group }
    enum InterfaceKind: Hashable { case any, kind, named }
    enum GeoKind: Hashable { case any, countries, except }
    enum LifetimeChoice: Hashable {
        case forever, untilQuit, untilRestart, untilLogout, until
        /// Starts counting when the rule is saved.
        case duration(AlertDecision.Remember)
    }

    /// Identity, statistics and flags the editor does not change.
    var base: Rule

    var action: RuleAction
    var appKind: AppKind
    var appRef: AppRef?
    var identifyBy: IdentifyBy
    var appGroupID: UUID?

    var direction: DirectionMatcher
    var serverKind: ServerKind
    var serverText: String
    var hostGroupID: UUID?
    var extras = RuleExtras()
    var portKind: PortKind
    var portGroupID: UUID?
    var portText: String
    var portEndText: String
    var transport: TransportMatcher
    var interfaceKind: InterfaceKind
    var interfaceType: NetworkInterface.Kind
    var interfaceName: String
    /// Geographic scope of the rule: any country, only these, or every country except these.
    var geoKind: GeoKind
    /// Chosen country codes, upper case and sorted.
    var geoCodes: [String]

    var lifetime: LifetimeChoice
    var untilDate: Date

    var groupID: UUID
    var name: String
    var notes: String
    var isEnabled: Bool
    /// Decides before every rule that is not a priority rule, and before blocklists.
    var isPriority: Bool
    /// Identified by path: keep matching when the program at the path is replaced (no pinned code hash).
    var allowUpdatesAtPath: Bool

    init(rule: Rule, now: Date = Date()) {
        base = rule
        action = rule.action
        let c = rule.condition
        switch c.app {
        case .any: appKind = .any; appRef = nil; appGroupID = nil; identifyBy = .signature
        case .app(let ref): appKind = .app; appRef = ref; appGroupID = nil; identifyBy = ref.identifyBy
        case .group(let id): appKind = .group; appRef = nil; appGroupID = id; identifyBy = .signature
        case .appleServices: appKind = .appleServices; appRef = nil; appGroupID = nil; identifyBy = .signature
        }
        direction = c.direction
        switch c.server {
        case .any: serverKind = .any; serverText = ""
        case .domain(let d): serverKind = .domain; serverText = d
        case .host(let h): serverKind = .host; serverText = h
        case .cidr(let r): serverKind = .address; serverText = r.description
        case .group(let id): serverKind = .group; serverText = ""; hostGroupID = id
        }
        switch c.port {
        case .any: portKind = .any; portText = ""; portEndText = ""
        case .single(let p): portKind = .single; portText = String(p); portEndText = ""
        case .range(let a, let b): portKind = .range; portText = String(a); portEndText = String(b)
        case .group(let id): portKind = .group; portText = ""; portEndText = ""; portGroupID = id
        }
        transport = c.transport
        switch c.interface {
        case .any: interfaceKind = .any; interfaceType = .wifi; interfaceName = ""
        case .kind(let k): interfaceKind = .kind; interfaceType = k; interfaceName = ""
        case .named(let n): interfaceKind = .named; interfaceType = .wifi; interfaceName = n
        }
        switch c.geo {
        case .any: geoKind = .any; geoCodes = []
        case .countries(let codes): geoKind = .countries; geoCodes = Set(codes.map { $0.uppercased() }).sorted()
        case .except(let codes): geoKind = .except; geoCodes = Set(codes.map { $0.uppercased() }).sorted()
        }
        switch rule.lifetime {
        case .forever: lifetime = .forever; untilDate = now.addingTimeInterval(86_400)
        case .untilQuit: lifetime = .untilQuit; untilDate = now.addingTimeInterval(86_400)
        case .untilRestart: lifetime = .untilRestart; untilDate = now.addingTimeInterval(86_400)
        case .untilLogout: lifetime = .untilLogout; untilDate = now.addingTimeInterval(86_400)
        case .until(let d): lifetime = .until; untilDate = d
        }
        groupID = rule.groupID
        name = rule.name
        notes = rule.notes
        isEnabled = rule.isEnabled
        isPriority = rule.isPriority
        extras = rule.extras ?? RuleExtras()
        if case .app(let ref) = c.app { allowUpdatesAtPath = ref.identifyBy == .path && ref.pinnedHash == nil } else { allowUpdatesAtPath = false }
    }

    mutating func toggleCountry(_ code: String) {
        geoCodes = Set(geoCodes).symmetricDifference([code.uppercased()]).sorted()
    }

    func generatedTitle(appGroups: [AppGroup], now: Date = Date()) -> String {
        guard case .success(let r) = build(now: now) else { return "" }
        return r.title(appGroups: appGroups)
    }

    var lifetimePhrase: String? {
        guard case .duration(let remember) = lifetime else { return nil }
        return "for \(remember.title.lowercased())"
    }

    /// The code directory hash of the program at a path; injectable for tests.
    var codeHash: (String) -> String? = AppIdentityResolver.codeHash(executablePath:)
    /// `build()` runs on every render of the editor; the file's signature is read once per path.
    private let hashMemo = HashMemo()

    private final class HashMemo {
        var path: String?
        var hash: String?
    }

    private func pathHash(_ path: String) -> String? {
        if hashMemo.path != path { hashMemo.path = path; hashMemo.hash = codeHash(path) }
        return hashMemo.hash
    }

    func build(now: Date = Date()) -> Result<Rule, DraftErrors> {
        var errors: [String] = []

        let app: AppMatcher
        switch appKind {
        case .any: app = .any
        case .app:
            if var ref = appRef {
                ref.identifyBy = ref.bundleID == nil ? .path : identifyBy
                if ref.identifyBy == .path && ref.path == nil { errors.append("This application has no known file path, so it can’t be identified by path.") }
                if ref.identifyBy == .path, !allowUpdatesAtPath, let path = ref.path {
                    // Pinned to the program as it is now, unless the rule already names a build.
                    ref.pinnedHash = ref.pinnedHash ?? pathHash(path)
                } else {
                    ref.pinnedHash = nil
                }
                app = .app(ref)
            } else { errors.append("Choose an application."); app = .any }
        case .group:
            if let id = appGroupID { app = .group(id) } else { errors.append("Choose an application group."); app = .any }
        case .appleServices: app = .appleServices
        }

        let server: ServerMatcher
        let text = serverText.trimmingCharacters(in: .whitespacesAndNewlines)
        switch serverKind {
        case .any: server = .any
        case .group:
            if let hostGroupID { server = .group(hostGroupID) } else { errors.append("Choose a host group."); server = .any }
        case .domain, .host:
            let isDomain = serverKind == .domain
            var value = DomainName.normalize(text)
            if isDomain, value.hasPrefix("*.") { value.removeFirst(2) }
            if value.isEmpty {
                errors.append(isDomain ? "Enter a domain, for example slack.com." : "Enter a host name, for example wss-primary.slack.com.")
                server = .any
            } else if IPAddress(value) != nil || CIDR(value) != nil {
                errors.append("“\(value)” is an IP address. Use “IP / Range” for addresses.")
                server = .any
            } else if !DomainName.isValid(value) {
                errors.append("“\(value)” is not a valid \(isDomain ? "domain" : "host name"). Use letters, digits, hyphens and dots.")
                server = .any
            } else {
                server = isDomain ? .domain(value) : .host(value)
            }
        case .address:
            if text.isEmpty { errors.append("Enter an IP address or a range such as 10.0.0.0/8."); server = .any }
            else if let cidr = CIDR(text) { server = .cidr(cidr) }
            else { errors.append("“\(text)” is not an IPv4 or IPv6 address or range (for example 203.0.113.0/24)."); server = .any }
        }

        let port: PortMatcher
        switch portKind {
        case .any: port = .any
        case .single:
            if let p = Self.parsePort(portText) { port = .single(p) } else { errors.append("Enter a port from 1 to 65535."); port = .any }
        case .range:
            if let a = Self.parsePort(portText), let b = Self.parsePort(portEndText) { port = .range(a, b) }
            else { errors.append("Enter both ends of the port range, each from 1 to 65535."); port = .any }
        case .group:
            if let id = portGroupID { port = .group(id) } else { errors.append("Choose a port group."); port = .any }
        }

        let interface: InterfaceMatcher
        switch interfaceKind {
        case .any: interface = .any
        case .kind: interface = .kind(interfaceType)
        case .named:
            let n = interfaceName.trimmingCharacters(in: .whitespacesAndNewlines)
            if n.isEmpty { errors.append("Enter an interface name, for example en0."); interface = .any } else { interface = .named(n) }
        }

        let geo: GeoMatcher
        switch geoKind {
        case .any: geo = .any
        case .countries, .except:
            if geoCodes.isEmpty {
                errors.append(geoKind == .countries ? "Choose at least one country." : "Choose at least one country to exclude.")
                geo = .any
            } else {
                geo = geoKind == .countries ? .countries(geoCodes) : .except(geoCodes)
            }
        }

        let life: RuleLifetime
        switch lifetime {
        case .forever: life = .forever
        case .untilQuit:
            life = .untilQuit
            if appKind != .app { errors.append("“Until Quit” needs a specific application.") }
        case .untilRestart: life = .untilRestart
        case .untilLogout: life = .untilLogout
        case .duration(let remember): life = .until(now.addingTimeInterval(remember.duration ?? 0))
        case .until:
            life = .until(untilDate)
            if untilDate <= now { errors.append("The expiry date must be in the future.") }
        }

        if action == .pass, extras.isEmpty { errors.append("Choose what the rule does besides continuing.") }

        guard errors.isEmpty else { return .failure(DraftErrors(messages: errors)) }

        var rule = base
        rule.action = action
        rule.condition = RuleCondition(app: app, server: server, port: port, transport: transport, direction: direction, interface: interface, geo: geo)
        rule.lifetime = life
        rule.groupID = groupID
        rule.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        rule.notes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        rule.isEnabled = isEnabled
        rule.isPriority = isPriority
        rule.extras = extras.isEmpty ? nil : extras
        return .success(rule)
    }

    static func parsePort(_ text: String) -> UInt16? {
        let t = text.trimmingCharacters(in: .whitespaces)
        guard let v = UInt16(t), v >= 1 else { return nil }
        return v
    }
}

struct DraftErrors: Error, Equatable {
    var messages: [String]
}
