import Foundation

/// Deterministic rule evaluation. No I/O, no clock reads (time is a parameter), no randomness.
///
/// ## Precedence (highest first)
///
/// A connection is first filtered down to the rules that *apply*:
/// 1. disabled rules are skipped; rules in disabled groups are skipped;
/// 2. rules in groups the **active profile** does not enable are skipped (no profile = every group applies);
/// 3. expired temporary rules (`RuleLifetime.until(date)` in the past) are skipped;
/// 4. rules whose conditions do not match the connection are skipped.
///
/// Among the remaining rules (and the matching blocklist entry, which acts as an any-app, any-port deny rule at
/// the specificity of the entry), the winner is chosen by, in order:
/// 0. **A priority rule beats one that is not** (`Rule.isPriority`). Blocklist entries are never priority.
/// 1. **More specific beats broader.** Specificity compares lexicographically: server (host or single IP >
///    domain, deeper domain first > CIDR, longer prefix first > any), then port (single > range > any), then
///    application (specific app > app group > any app), then the count of transport/direction/interface conditions.
/// 2. **At equal specificity a user rule beats a blocklist entry.** This is how "exceptions" to a blocklist
///    work: an allow rule for the same domain wins, but a broader allow ("Allow Safari → any server") loses to
///    a blocklist entry for a specific domain.
/// 3. **Deny beats ask beats allow.**
/// 4. Newest `createdAt`, then rule id (so the result is total and stable).
///
/// The system DHCP client is allowed before any of this (`Verdict.Source.systemEssential`): its server replies
/// arrive as incoming flows, and denying them leaves the Mac with no IPv4 address on a network it joins.
///
/// If nothing applies the default is: outgoing → the `OperatingMode` (ask / allow / deny); incoming → allowed
/// when it comes from the local network and `allowIncomingFromLocalNetwork` is on (as Little Snitch's factory rules
/// do), else the active profile's incoming default (allow if there is no profile).
public struct RuleEngine: Sendable {
    public struct Configuration: Sendable, Codable {
        public var rules: [Rule]
        public var groups: [RuleGroup]
        public var blocklists: [Blocklist]
        public var appGroups: [AppGroup]
        public var profile: Profile?
        public var mode: OperatingMode
        /// When false the engine allows everything (`Verdict.Source.filterDisabled`).
        public var filterEnabled: Bool
        /// Incoming connections no rule decides are allowed from the local network (`ConnectionRequest.isFromLocalNetwork`).
        public var allowIncomingFromLocalNetwork: Bool
        /// While active, every connection is allowed (`Verdict.Source.paused`).
        public var pause: FilterPause?
        /// Panic mode (`Verdict.Source.lockdown`): everything stops except explicit Allow rules, the local
        /// network, incoming-local allowance and system DHCP. It overrides a pause — it is the panic switch.
        public var lockdown: Bool
        /// IDS mode: rules are still evaluated and their matches recorded, but nothing is blocked — every
        /// connection is allowed and the verdict's reason says what the matching rule would have done. Lockdown still applies.
        public var monitorOnly: Bool
        /// Top to bottom evaluation: rule and blocklist ids, first to last, and the first one that matches decides.
        /// Nil decides by precedence, whatever the order.
        public var order: [UUID]?
        public var hostGroups: [HostGroup]
        public var portGroups: [PortGroup]

        public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                    profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                    allowIncomingFromLocalNetwork: Bool = true, pause: FilterPause? = nil, lockdown: Bool = false,
                    monitorOnly: Bool = false, order: [UUID]? = nil, hostGroups: [HostGroup] = [], portGroups: [PortGroup] = []) {
            self.rules = rules; self.groups = groups; self.blocklists = blocklists; self.appGroups = appGroups
            self.profile = profile; self.mode = mode; self.filterEnabled = filterEnabled
            self.allowIncomingFromLocalNetwork = allowIncomingFromLocalNetwork; self.pause = pause; self.lockdown = lockdown
            self.monitorOnly = monitorOnly
            self.order = order
            self.hostGroups = hostGroups
            self.portGroups = portGroups
        }

        private enum CodingKeys: String, CodingKey {
            case rules, groups, blocklists, appGroups, profile, mode, filterEnabled, allowIncomingFromLocalNetwork, pause, lockdown, monitorOnly, order, hostGroups, portGroups
        }

        /// Tolerant decoding: a configuration saved by an older version allows the local network and is not locked down.
        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.init(rules: try c.decode([Rule].self, forKey: .rules), groups: try c.decode([RuleGroup].self, forKey: .groups),
                      blocklists: try c.decode([Blocklist].self, forKey: .blocklists), appGroups: try c.decode([AppGroup].self, forKey: .appGroups),
                      profile: try c.decodeIfPresent(Profile.self, forKey: .profile), mode: try c.decode(OperatingMode.self, forKey: .mode),
                      filterEnabled: try c.decode(Bool.self, forKey: .filterEnabled),
                      allowIncomingFromLocalNetwork: try c.decodeIfPresent(Bool.self, forKey: .allowIncomingFromLocalNetwork) ?? true,
                      pause: try c.decodeIfPresent(FilterPause.self, forKey: .pause),
                      lockdown: try c.decodeIfPresent(Bool.self, forKey: .lockdown) ?? false,
                      monitorOnly: try c.decodeIfPresent(Bool.self, forKey: .monitorOnly) ?? false,
                      order: try c.decodeIfPresent([UUID].self, forKey: .order),
                      hostGroups: try c.decodeIfPresent([HostGroup].self, forKey: .hostGroups) ?? [],
                      portGroups: try c.decodeIfPresent([PortGroup].self, forKey: .portGroups) ?? [])
        }
    }

    /// Each rule whose port is a group becomes one rule per entry, with the same id. An entry for another protocol than
    /// the rule's own is left out, and a group that no longer exists leaves the rule matching nothing.
    static func expandingPortGroups(_ rules: [Rule], groups: [PortGroup]) -> [Rule] {
        guard rules.contains(where: { if case .group = $0.condition.port { true } else { false } }) else { return rules }
        let items = Dictionary(groups.map { ($0.id, $0.items) }, uniquingKeysWith: { first, _ in first })
        return rules.flatMap { rule -> [Rule] in
            guard case .group(let id) = rule.condition.port else { return [rule] }
            return (items[id] ?? []).compactMap { item in
                var copy = rule
                switch (rule.condition.transport, item.transport) {
                case (.any, let t): copy.condition.transport = t
                case (let own, .any): copy.condition.transport = own
                case (let own, let t) where own == t: break
                default: return nil
                }
                copy.condition.port = item.matcher
                return copy
            }
        }
    }

    /// Which code decides: "Rust" when `libegron_engine.dylib` was found and loaded, else "Swift".
    public static var implementation: String { RustLibrary.shared == nil ? "Swift" : "Rust" }

    public let configuration: Configuration
    private let activeGroupIDs: Set<UUID>
    private let ruleIndex: RuleIndex
    /// Enabled rules in an active group that identify their program by a path pinned to its code.
    private let pinnedPathRules: [Rule]
    private let blocklistIndex: BlocklistIndex
    /// The list versions `blocklistIndex` was built from, in order, so a later engine can reuse it.
    private let indexedLists: [BlocklistVersion]
    let blocklistNames: [UUID: String]
    private let blocklistScopes: [UUID: BlocklistScope]
    /// Where each id sits in `Configuration.order`; nil when evaluating by precedence.
    private let positions: [UUID: Int]?
    /// Each host group's entries, read once.
    private let hostMatchers: [UUID: [ServerMatcher]]
    /// Resolves a remote IP to its ISO 3166 alpha-2 country code, or nil when unknown.
    /// Engines without a lookup (e.g. the filter extension, which has no geo database)
    /// never match geo conditions — see docs.
    let countryLookup: (@Sendable (String) -> String?)?
    /// The Rust engine that decides in place of the Swift code below, when the library is there.
    let rust: RustEngine?

    /// - Parameter previous: An engine whose blocklist index is reused when the active lists are the same versions,
    ///   so a rule change does not rebuild an index of hundreds of thousands of entries.
    /// - Parameter useRust: nil uses the Rust engine whenever its library can be loaded; false decides in Swift.
    public init(_ configuration: Configuration, reusing previous: RuleEngine? = nil,
                countryLookup: (@Sendable (String) -> String?)? = nil, useRust: Bool? = nil) {
        // A rule for a port group is read as one rule per entry, so the matching itself never meets a group.
        var configuration = configuration
        configuration.rules = Self.expandingPortGroups(configuration.rules, groups: configuration.portGroups)
        self.configuration = configuration
        self.countryLookup = countryLookup
        let profile = configuration.profile
        let activeGroupIDs = Set(configuration.groups.filter { g in
            g.isEnabled && (profile == nil || profile!.enabledGroupIDs.contains(g.id))
        }.map(\.id))
        self.activeGroupIDs = activeGroupIDs
        self.ruleIndex = RuleIndex(rules: configuration.rules, activeGroupIDs: activeGroupIDs)
        self.pinnedPathRules = configuration.rules.filter { rule in
            guard rule.isEnabled, rule.action != .pass, activeGroupIDs.contains(rule.groupID),
                  case .app(let ref) = rule.condition.app else { return false }
            return ref.identifyBy == .path && ref.pinnedHash != nil
        }
        let positions = configuration.order.map { order in
            Dictionary(order.enumerated().map { ($0.element, $0.offset) }, uniquingKeysWith: { first, _ in first })
        }
        self.positions = positions
        self.hostMatchers = Dictionary(configuration.hostGroups.map { ($0.id, $0.matchers) }, uniquingKeysWith: { first, _ in first })
        var activeLists = configuration.blocklists.filter { l in
            l.isEnabled && (profile == nil || profile!.enabledBlocklistIDs.contains(l.id))
        }
        // The index credits an entry to the first list holding it, which top to bottom must be the highest one.
        if let positions { activeLists.sort { (positions[$0.id] ?? .max) < (positions[$1.id] ?? .max) } }
        let versions = activeLists.map(\.version)
        var rust: RustEngine?
        if useRust != false, let library = RustLibrary.shared {
            var shared = previous?.indexedLists == versions ? previous?.rust?.blocklist : nil
            if shared == nil, !activeLists.isEmpty { shared = RustBlocklist(library, lists: activeLists) }
            if shared != nil || activeLists.isEmpty { rust = RustEngine(library, configuration: configuration, blocklist: shared) }
        }
        self.rust = rust
        if rust != nil {
            // The Rust side holds the entries; a second index here would hold them twice.
            self.blocklistIndex = BlocklistIndex(lists: [])
        } else if let previous, previous.indexedLists == versions, previous.rust == nil {
            self.blocklistIndex = previous.blocklistIndex
        } else {
            self.blocklistIndex = BlocklistIndex(lists: activeLists)
        }
        self.indexedLists = versions
        self.blocklistNames = Dictionary(configuration.blocklists.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        self.blocklistScopes = Dictionary(configuration.blocklists.map { ($0.id, $0.scope) }, uniquingKeysWith: { first, _ in first })
    }

    public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                allowIncomingFromLocalNetwork: Bool = true, countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.init(Configuration(rules: rules, groups: groups, blocklists: blocklists, appGroups: appGroups,
                                profile: profile, mode: mode, filterEnabled: filterEnabled,
                                allowIncomingFromLocalNetwork: allowIncomingFromLocalNetwork),
                  countryLookup: countryLookup)
    }

    public func evaluate(_ request: ConnectionRequest, now: Date = Date()) -> Verdict {
        if rust != nil { return rustVerdict(request, now: now, monitoring: true) }
        let verdict = decide(request, now: now)
        // Lockdown is the panic switch, so it also overrides monitoring mode.
        guard configuration.monitorOnly, !configuration.lockdown, verdict.action != .allow else { return verdict }
        // IDS: keep the match — the rule's counters, the monitor and the per-rule traffic stay
        // meaningful — but never block. The reason says what the rule would have done.
        return Verdict(action: .allow, source: verdict.source,
                       reason: "Monitoring mode: “\(verdict.reason)” would have \(verdict.action.title.lowercased()); the connection was allowed")
    }

    private func decide(_ request: ConnectionRequest, now: Date) -> Verdict {
        let cfg = configuration
        guard cfg.filterEnabled else {
            return Verdict(action: .allow, source: .filterDisabled, reason: "Filter is off, connection not evaluated")
        }
        if Self.isSystemDHCP(request) {
            return Verdict(action: .allow, source: .systemEssential, reason: "Network address setup by macOS, always allowed")
        }
        if let pause = cfg.pause, !cfg.lockdown, pause.isActive(at: now) {
            let until = pause.until.map { "until " + $0.formatted(date: .omitted, time: .shortened) } ?? "until the Mac restarts"
            return Verdict(action: .allow, source: .paused, reason: "Protection is paused \(until), so every connection is allowed")
        }
        let best = positions.map { first(for: request, now: now, positions: $0) } ?? strongest(for: request, now: now)
        if let best {
            switch best.kind {
            case .rule(let rule):
                // In Lockdown an Ask rule cannot prompt — it becomes a deny with the rule as its context.
                if cfg.lockdown, rule.action != .allow {
                    return Verdict(action: .deny, source: .lockdown,
                                   reason: "Lockdown is on: only Allow rules pass (“\(rule.title(appGroups: cfg.appGroups))” would have \(rule.action.title.lowercased()))")
                }
                return Verdict(action: rule.action, source: .rule(rule.id), reason: rule.title(appGroups: cfg.appGroups))
            case .blocklist(let hit):
                let name = blocklistNames[hit.listID] ?? "blocklist"
                return Verdict(action: .deny, source: .blocklist(id: hit.listID, entry: hit.entry),
                               reason: "Blocked by blocklist “\(name)” (matches \(hit.entry))")
            }
        }
        // A pinned path rule that would have matched the earlier build: say so, the program at that path changed.
        let changed = hasChangedProgramRule(request, now: now) ? "The program changed since its rule was made. " : ""
        if request.direction == .incoming {
            if cfg.allowIncomingFromLocalNetwork && request.isFromLocalNetwork {
                return Verdict(action: .allow, source: .localNetworkIncoming,
                               reason: "No rule matched: incoming connections from the local network are allowed")
            }
            if cfg.lockdown {
                return Verdict(action: .deny, source: .lockdown,
                               reason: "Lockdown is on: incoming connections need an explicit Allow rule")
            }
            let a = cfg.profile?.incomingDefault.action ?? .allow
            return Verdict(action: a, source: .incomingDefault,
                           reason: changed + "No rule matched: incoming connections are \(a == .allow ? "allowed" : "denied") by default")
        }
        if cfg.lockdown {
            // Panic mode cuts the world, not the room: printers, AirPlay, Bonjour and the rest of the LAN stay up.
            if request.isFromLocalNetwork {
                return Verdict(action: .allow, source: .lockdown, reason: "Lockdown is on: the local network stays reachable")
            }
            return Verdict(action: .deny, source: .lockdown,
                           reason: changed + "Lockdown is on: only connections with an Allow rule go through")
        }
        let reason: String
        switch cfg.mode {
        case .alert: reason = "No rule matched: Alert Mode asks you"
        case .silentAllow: reason = "No rule matched: Silent Allow lets it through"
        case .silentDeny: reason = "No rule matched: Silent Deny blocks it"
        }
        return Verdict(action: cfg.mode.defaultAction, source: .modeDefault(cfg.mode), reason: changed + reason)
    }

    /// By precedence: the strongest applicable rule or blocklist entry.
    private func strongest(for request: ConnectionRequest, now: Date) -> Candidate? {
        var best: Candidate?
        for rule in applicableRules(for: request, now: now) where rule.action != .pass {
            let c = Candidate(rule: rule, spec: specificity(of: rule, for: request))
            if best == nil || c.beats(best!) { best = c }
        }
        // Incoming connections are matched by address only: the caller's name is whatever its own DNS says.
        if let hit = blocklistIndex.match(host: request.direction == .outgoing ? request.host : nil, ip: request.ip,
                                          where: { applies($0, to: request) }) {
            let c = Candidate(blocklist: hit)
            if best == nil || c.beats(best!) { best = c }
        }
        return best
    }

    /// A rule for a host group ranks as the same rule written for the narrowest entry that matched.
    private func specificity(of rule: Rule, for request: ConnectionRequest) -> Specificity {
        guard case .group(let id) = rule.condition.server else { return rule.condition.specificity }
        let matched = (hostMatchers[id] ?? []).filter { serverMatches($0, request) }.map { entry in
            var condition = rule.condition
            condition.server = entry
            return condition.specificity
        }
        return matched.max() ?? rule.condition.specificity
    }

    private func serverMatches(_ server: ServerMatcher, _ r: ConnectionRequest) -> Bool {
        switch server {
        case .any: return true
        case .host(let h): return r.host.map { DomainName.normalize(h) == $0 } ?? false
        case .domain(let d): return r.host.map { DomainName.matches(host: $0, domain: d) } ?? false
        case .cidr(let range): return r.ip.flatMap(IPAddress.init).map(range.contains) ?? false
        case .group(let id): return hostMatchers[id]?.contains { serverMatches($0, r) } ?? false
        }
    }

    /// Top to bottom: the highest applicable rule or blocklist. One missing from the order comes last.
    private func first(for request: ConnectionRequest, now: Date, positions: [UUID: Int]) -> Candidate? {
        var best: (position: Int, candidate: Candidate)?
        func consider(_ candidate: Candidate, _ position: Int) {
            if let current = best, position > current.position || (position == current.position && !candidate.beats(current.candidate)) { return }
            best = (position, candidate)
        }
        for rule in applicableRules(for: request, now: now) where rule.action != .pass {
            consider(Candidate(rule: rule, spec: specificity(of: rule, for: request)), positions[rule.id] ?? .max)
        }
        if let hit = blocklistIndex.match(host: request.direction == .outgoing ? request.host : nil, ip: request.ip,
                                          where: { applies($0, to: request) }, rank: { positions[$0.listID] ?? .max }) {
            consider(Candidate(blocklist: hit), positions[hit.listID] ?? .max)
        }
        return best?.candidate
    }

    /// A browsers-only list ignores connections from every other app: the list then acts as an “ads in browsers”
    /// control instead of a global block.
    private func applies(_ hit: BlocklistIndex.Hit, to request: ConnectionRequest) -> Bool {
        (blocklistScopes[hit.listID] ?? .allApps) == .allApps || KnownBrowsers.isBrowser(request.app)
    }

    /// The order precedence gives: read top to bottom, it decides as precedence does. A blocklist takes one place,
    /// above the first rule that names no server and is not a priority rule.
    public static func precedenceOrder(rules: [Rule], blocklists: [Blocklist]) -> [UUID] {
        // Rules that only continue go first, so every one of them is still reached.
        let passing = rules.filter { $0.action == .pass }.map(\.id)
        let sorted = rules.filter { $0.action != .pass }.map { Candidate(rule: $0, spec: $0.condition.specificity) }.sorted { $0.beats($1) }
        let ids = sorted.compactMap { candidate -> UUID? in
            if case .rule(let rule) = candidate.kind { rule.id } else { nil }
        }
        let lists = sorted.firstIndex { !$0.isPriority && $0.spec.serverRank == 0 } ?? ids.endIndex
        return passing + Array(ids[..<lists]) + blocklists.map(\.id) + Array(ids[lists...])
    }

    /// An applicable rule identifies the app by a path pinned to other code, and would match otherwise.
    func hasChangedProgramRule(_ request: ConnectionRequest, now: Date) -> Bool {
        pinnedPathRules.contains { rule in
            guard case .app(var ref) = rule.condition.app, ref.isChangedProgram(request.app),
                  !rule.lifetime.isExpired(at: now) else { return false }
            ref.pinnedHash = nil
            var condition = rule.condition
            condition.app = .app(ref)
            return matches(condition, request, action: rule.action)
        }
    }

    static let systemDHCPClientPath = "/usr/libexec/configd"

    /// DHCP between the Apple-signed system network daemon and a DHCP server: UDP with the server on port 67
    /// (IPv4) or 547 (DHCPv6), either direction.
    static func isSystemDHCP(_ r: ConnectionRequest) -> Bool {
        r.app.path == systemDHCPClientPath && r.app.signing.kind == .appleSystem
            && r.transport == .udp && (r.port == 67 || r.port == 547)
    }

    /// Rules that pass the enabled / group / profile / expiry filters and whose conditions match.
    public func applicableRules(for request: ConnectionRequest, now: Date) -> [Rule] {
        ruleIndex.candidates(for: request).filter { rule in
            !rule.lifetime.isExpired(at: now) && matches(rule.condition, request, action: rule.action)
        }
    }

    /// The rules whose extras this connection sets off: the one that decides it, and the matching rules that only
    /// continue. Top to bottom, only those above the decision count.
    public func extraRules(for request: ConnectionRequest, now: Date = Date()) -> [Rule] {
        let verdict = rust != nil ? rustVerdict(request, now: now, monitoring: false) : decide(request, now: now)
        switch verdict.source {
        case .filterDisabled, .paused, .systemEssential: return []
        default: break
        }
        let decider = verdict.matchedRuleID ?? verdict.matchedBlocklistID
        let limit = positions.map { positions in decider.flatMap { positions[$0] } ?? .max } ?? .max
        return applicableRules(for: request, now: now).filter { rule in
            guard rule.extras?.isEmpty == false else { return false }
            return rule.id == decider || (rule.action == .pass && positions.map { ($0[rule.id] ?? .max) < limit } ?? true)
        }
    }

    /// True when an active rule written for this app (not for every app) names a host or a domain.
    public func hasNamedServerRule(for app: AppIdentity, now: Date = Date()) -> Bool {
        configuration.rules.contains { rule in
            guard rule.isEnabled, activeGroupIDs.contains(rule.groupID), !rule.lifetime.isExpired(at: now) else { return false }
            switch rule.condition.server {
            case .host, .domain: break
            case .group(let id):
                guard hostMatchers[id]?.contains(where: { if case .cidr = $0 { false } else { true } }) == true else { return false }
            case .any, .cidr: return false
            }
            switch rule.condition.app {
            case .any: return false
            case .app(let ref): return ref.matches(app)
            case .group(let id): return configuration.appGroups.first(where: { $0.id == id })?.contains(app) == true
            case .appleServices: return AppleServices.contains(app)
            }
        }
    }

    /// `action` is the rule's: one that holds a connection back also covers tools inside the application it names.
    public func matches(_ c: RuleCondition, _ r: ConnectionRequest, action: RuleAction = .allow) -> Bool {
        let covers = { (ref: AppRef) in ref.matches(r.app) || (action != .allow && ref.contains(toolIn: r.app)) }
        switch c.app {
        case .any: break
        case .app(let ref): if !covers(ref) { return false }
        case .group(let id):
            guard let g = configuration.appGroups.first(where: { $0.id == id }), g.members.contains(where: covers) else { return false }
        case .appleServices: if !AppleServices.contains(r.app) { return false }
        }
        if !serverMatches(c.server, r) { return false }
        if !geoMatches(c.geo, r) { return false }
        return c.port.matches(r.servicePort) && c.transport.matches(r.transport) && c.direction.matches(r.direction) && c.interface.matches(r.interface)
    }

    /// Geo condition: without a country lookup (no database yet) the condition never
    /// matches, so geo rules stay inert instead of guessing. An address that cannot be
    /// resolved, including a local network one, also does not match.
    private func geoMatches(_ geo: GeoMatcher, _ r: ConnectionRequest) -> Bool {
        switch geo {
        case .any: return true
        case .countries(let list), .except(let list):
            guard !list.isEmpty, let ip = r.ip, let code = countryLookup?(ip)?.uppercased() else { return false }
            let contains = list.contains { $0.uppercased() == code }
            if case .countries = geo { return contains }
            return !contains
        }
    }

    private struct Candidate {
        enum Kind { case rule(Rule), blocklist(BlocklistIndex.Hit) }
        var kind: Kind
        var spec: Specificity

        init(rule: Rule, spec: Specificity) { kind = .rule(rule); self.spec = spec }
        init(blocklist hit: BlocklistIndex.Hit) { kind = .blocklist(hit); spec = hit.specificity }

        var isUser: Bool { if case .rule = kind { true } else { false } }
        var isPriority: Bool { if case .rule(let r) = kind { r.isPriority } else { false } }
        var actionRank: Int {
            switch kind {
            case .blocklist: 2
            case .rule(let r): r.action == .deny ? 2 : (r.action == .ask ? 1 : 0)
            }
        }
        var created: Date { if case .rule(let r) = kind { r.createdAt } else { .distantPast } }
        var tieID: String { if case .rule(let r) = kind { r.id.uuidString } else { "" } }

        func beats(_ o: Candidate) -> Bool {
            if isPriority != o.isPriority { return isPriority }
            if spec != o.spec { return spec > o.spec }
            if isUser != o.isUser { return isUser }
            if actionRank != o.actionRank { return actionRank > o.actionRank }
            if created != o.created { return created > o.created }
            return tieID > o.tieID
        }
    }
}
