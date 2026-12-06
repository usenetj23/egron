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

        public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                    profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                    allowIncomingFromLocalNetwork: Bool = true, pause: FilterPause? = nil, lockdown: Bool = false,
                    monitorOnly: Bool = false) {
            self.rules = rules; self.groups = groups; self.blocklists = blocklists; self.appGroups = appGroups
            self.profile = profile; self.mode = mode; self.filterEnabled = filterEnabled
            self.allowIncomingFromLocalNetwork = allowIncomingFromLocalNetwork; self.pause = pause; self.lockdown = lockdown
            self.monitorOnly = monitorOnly
        }

        private enum CodingKeys: String, CodingKey {
            case rules, groups, blocklists, appGroups, profile, mode, filterEnabled, allowIncomingFromLocalNetwork, pause, lockdown, monitorOnly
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
                      monitorOnly: try c.decodeIfPresent(Bool.self, forKey: .monitorOnly) ?? false)
        }
    }

    public let configuration: Configuration
    private let activeGroupIDs: Set<UUID>
    private let blocklistIndex: BlocklistIndex
    /// The list versions `blocklistIndex` was built from, in order, so a later engine can reuse it.
    private let indexedLists: [BlocklistVersion]
    private let blocklistNames: [UUID: String]
    private let blocklistScopes: [UUID: BlocklistScope]
    /// Resolves a remote IP to its ISO 3166 alpha-2 country code, or nil when unknown.
    /// Engines without a lookup (e.g. the filter extension, which has no geo database)
    /// never match geo conditions — see docs.
    private let countryLookup: (@Sendable (String) -> String?)?

    /// - Parameter previous: An engine whose blocklist index is reused when the active lists are the same versions,
    ///   so a rule change does not rebuild an index of hundreds of thousands of entries.
    public init(_ configuration: Configuration, reusing previous: RuleEngine? = nil,
                countryLookup: (@Sendable (String) -> String?)? = nil) {
        self.configuration = configuration
        self.countryLookup = countryLookup
        let profile = configuration.profile
        self.activeGroupIDs = Set(configuration.groups.filter { g in
            g.isEnabled && (profile == nil || profile!.enabledGroupIDs.contains(g.id))
        }.map(\.id))
        let activeLists = configuration.blocklists.filter { l in
            l.isEnabled && (profile == nil || profile!.enabledBlocklistIDs.contains(l.id))
        }
        let versions = activeLists.map(\.version)
        if let previous, previous.indexedLists == versions {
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
        var best: Candidate?
        for rule in applicableRules(for: request, now: now) {
            let c = Candidate(rule: rule, spec: rule.condition.specificity)
            if best == nil || c.beats(best!) { best = c }
        }
        if request.direction == .outgoing, let hit = blocklistIndex.match(host: request.host, ip: request.ip) {
            // A browsers-only list ignores connections from every other app: the list
            // then acts as an “ads in browsers” control instead of a global block.
            let scope = blocklistScopes[hit.listID] ?? .allApps
            if scope == .allApps || KnownBrowsers.isBrowser(request.app) {
                let c = Candidate(blocklist: hit)
                if best == nil || c.beats(best!) { best = c }
            }
        }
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

    /// An applicable rule identifies the app by a path pinned to other code, and would match otherwise.
    private func hasChangedProgramRule(_ request: ConnectionRequest, now: Date) -> Bool {
        configuration.rules.contains { rule in
            guard case .app(var ref) = rule.condition.app, ref.isChangedProgram(request.app), rule.isEnabled,
                  activeGroupIDs.contains(rule.groupID), !rule.lifetime.isExpired(at: now) else { return false }
            ref.pinnedHash = nil
            var condition = rule.condition
            condition.app = .app(ref)
            return matches(condition, request)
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
        configuration.rules.filter { rule in
            rule.isEnabled && activeGroupIDs.contains(rule.groupID) && !rule.lifetime.isExpired(at: now)
                && matches(rule.condition, request)
        }
    }

    /// True when an active rule written for this app (not for every app) names a host or a domain.
    public func hasNamedServerRule(for app: AppIdentity, now: Date = Date()) -> Bool {
        configuration.rules.contains { rule in
            guard rule.isEnabled, activeGroupIDs.contains(rule.groupID), !rule.lifetime.isExpired(at: now) else { return false }
            switch rule.condition.server {
            case .host, .domain: break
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

    public func matches(_ c: RuleCondition, _ r: ConnectionRequest) -> Bool {
        switch c.app {
        case .any: break
        case .app(let ref): if !ref.matches(r.app) { return false }
        case .group(let id):
            guard let g = configuration.appGroups.first(where: { $0.id == id }), g.contains(r.app) else { return false }
        case .appleServices: if !AppleServices.contains(r.app) { return false }
        }
        switch c.server {
        case .any: break
        case .host(let h): guard let host = r.host, DomainName.normalize(h) == host else { return false }
        case .domain(let d): guard let host = r.host, DomainName.matches(host: host, domain: d) else { return false }
        case .cidr(let range):
            guard let ip = r.ip.flatMap(IPAddress.init), range.contains(ip) else { return false }
        }
        if !geoMatches(c.geo, r) { return false }
        return c.port.matches(r.port) && c.transport.matches(r.transport) && c.direction.matches(r.direction) && c.interface.matches(r.interface)
    }

    /// Geo condition: without a country lookup (the filter extension ships no geo
    /// database) the condition never matches, so geo rules stay inert there instead
    /// of guessing. An address that cannot be resolved also does not match.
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
