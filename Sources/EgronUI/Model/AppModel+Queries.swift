import Foundation
import EgronCore

extension AppModel {
    // MARK: - Connections

    public func connectionsInRange(_ range: TrafficRange, applySearch: Bool = false, now: Date = Date()) -> [Connection] {
        let base = connectionsSince(now.addingTimeInterval(-range.duration))
        return applySearch ? base.filter(matchesSearch) : Array(base)
    }

    public func connectionsSince(_ date: Date) -> ArraySlice<Connection> {
        let list = connections
        var low = 0, high = list.count
        while low < high {
            let mid = (low + high) / 2
            if list[mid].lastSeen >= date { low = mid + 1 } else { high = mid }
        }
        return list[..<low]
    }

    public var filteredConnections: [Connection] { connectionsInRange(monitorRange, applySearch: true) }

    public func matchesSearch(_ c: Connection) -> Bool {
        let q = searchText.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return true }
        // The resolved reverse-DNS name is what the monitor shows for an unnamed address, so it is searchable too.
        var hay = [c.app.name, c.endpoint.host ?? "", resolvedHosts[c.endpoint.ip] ?? "", c.endpoint.ip, String(c.servicePort), c.endpoint.transport.title,
                   PortServices.name(for: c.servicePort) ?? ""]
        if settings.showLocations { hay += [c.endpoint.geo?.city ?? "", c.endpoint.geo?.country ?? "", c.endpoint.geo?.countryCode ?? ""] }
        return hay.contains { $0.lowercased().contains(q) }
    }

    public func connectionGroups(by grouping: ConnectionGrouping, range: TrafficRange? = nil, applySearch: Bool = true) -> [ConnectionGroup] {
        let list = connectionsInRange(range ?? monitorRange, applySearch: applySearch)
        var buckets: [String: [Connection]] = [:]
        var order: [String] = []
        func key(_ c: Connection) -> String {
            switch grouping {
            case .apps: c.app.id
            case .domains: DomainName.baseDomain(of: c.endpoint.displayHost)
            case .countries: c.endpoint.geo?.countryCode ?? "??"
            }
        }
        for c in list { let k = key(c); if buckets[k] == nil { order.append(k) }; buckets[k, default: []].append(c) }
        return order.map { k in
            let cs = buckets[k]!
            let first = cs[0]
            let title: String
            switch grouping {
            case .apps: title = first.app.name
            case .domains: title = k
            case .countries: title = first.endpoint.geo?.country ?? "Unknown location"
            }
            let location = GroupLocation.text(for: cs, groupedByCountry: grouping == .countries)
            return ConnectionGroup(id: "\(grouping.rawValue):\(k)", grouping: grouping, title: title,
                                   app: grouping == .apps ? first.app : nil, countryCode: grouping == .countries ? k : nil, connections: cs,
                                   bytesSent: cs.reduce(0) { $0 + $1.bytesSent }, bytesReceived: cs.reduce(0) { $0 + $1.bytesReceived },
                                   totalConnections: cs.reduce(0) { $0 + $1.connectionCount }, lastSeen: cs.map(\.lastSeen).max() ?? .distantPast,
                                   isLive: cs.contains { $0.isLive }, verdict: aggregate(cs), locationSummary: location)
        }
    }

    func aggregate(_ cs: [Connection]) -> RuleBadge.Kind {
        let denied = cs.filter(\.isDenied).count
        return denied == 0 ? .allowed : (denied == cs.count ? .denied : .mixed)
    }

    /// Reads `connections` so views follow the flow's updates; the flow table itself is not observed.
    public func connection(id: String?) -> Connection? {
        _ = connections
        return id.flatMap { flows[$0] }
    }

    public var monitorSummary: String {
        let list = connectionsSince(Date().addingTimeInterval(-monitorRange.duration))
        let apps = Set(list.map(\.app.id)).count
        let undecided = undecidedIDs(among: list).count
        return "\(apps) \(apps == 1 ? "app" : "apps"), \(list.count) \(list.count == 1 ? "connection" : "connections"), "
            + (undecided > 0 ? "\(undecided) undecided, " : "") + monitorRange.title.lowercased()
    }

    // MARK: - Rules

    public func rules(in group: RuleGroup) -> [Rule] {
        rules.filter { $0.groupID == group.id }.sorted { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.createdAt < $1.createdAt }
    }

    public func group(id: UUID) -> RuleGroup? { groups.first { $0.id == id } }
    public func rule(id: UUID?) -> Rule? { id.flatMap { id in rules.first { $0.id == id } } }
    public var defaultGroup: RuleGroup? {
        groups.first { $0.name == "My Rules" } ?? groups.first
    }

    public func ruleTitle(_ rule: Rule) -> String { naming(rule, rule.displayName(appGroups: appGroups)) }
    public func ruleSentence(_ rule: Rule) -> String { naming(rule, rule.title(appGroups: appGroups)) }

    /// The core knows no host group names, so its stand-in is filled in here.
    private func naming(_ rule: Rule, _ text: String) -> String {
        var text = text
        if case .group = rule.condition.server {
            text = text.replacingOccurrences(of: ServerMatcher.group(UUID()).phrase, with: serverText(rule.condition.server))
        }
        if case .group(let id) = rule.condition.port {
            let name = portGroups.first { $0.id == id }.map { "port group “\($0.name)”" } ?? "a missing port group"
            text = text.replacingOccurrences(of: "a port group", with: name)
        }
        return text
    }

    /// Cached per rules revision and for at most 30 seconds, since expiry depends on the clock.
    public var ruleSuggestions: [RuleSuggestion] {
        refreshAnalysisCache()
        if let cached = analysisCache.suggestions { return cached }
        // A rule in a switched off separator decides nothing, so it cannot cover another.
        let fresh = RuleAnalyzer.suggestions(rules: enforcedRules, groups: groups, profiles: profiles, blocked: enabledBlocklistIndex(),
                                              appInstalled: appInstalled, order: evaluationOrder)
        analysisCache.suggestions = fresh
        analysisCache.byRule = Dictionary(fresh.map { ($0.ruleID, $0.kind) }, uniquingKeysWith: { a, _ in a })
        return fresh
    }
    public func suggestion(for rule: Rule) -> RuleSuggestionKind? {
        _ = ruleSuggestions
        return analysisCache.byRule[rule.id]
    }
    public func explanation(for rule: Rule) -> String {
        refreshAnalysisCache()
        if let text = analysisCache.explanations[rule.id] { return text }
        let enforced = enforcedRules
        let text = RuleAnalyzer.explanation(for: enforced.first { $0.id == rule.id } ?? rule, in: enforced, groups: groups, appGroups: appGroups,
                                            profiles: profiles, blocked: enabledBlocklistIndex(), appInstalled: appInstalled, order: evaluationOrder)
        analysisCache.explanations[rule.id] = text
        return text
    }

    /// Building the index of large lists takes a while, so it is kept until the enabled lists change.
    private func enabledBlocklistIndex() -> BlocklistIndex {
        // Top to bottom, only a list applying to every app can keep a rule from ever deciding.
        let enabled = enforcedBlocklists.filter { $0.isEnabled && (!isTopToBottom || $0.scope == .allApps) }
        let key = enabled.map { "\($0.id)|\($0.updatedAt.timeIntervalSince1970)|\($0.entries.count)" }
        if let cached = redundancyIndex, cached.key == key { return cached.index }
        let index = BlocklistIndex(lists: enabled)
        redundancyIndex = (key, index)
        return index
    }

    private func refreshAnalysisCache() {
        _ = (rules, groups, appGroups)   // subscribe the caller to rule changes even on a cache hit
        let now = Date()
        guard analysisCache.revision != analysisRevision || now.timeIntervalSince(analysisCache.computedAt) > 30 else { return }
        analysisCache = AnalysisCache(revision: analysisRevision, computedAt: now)
    }
    public func profilesIncluding(group: RuleGroup) -> [Profile] { profiles.filter { $0.enabledGroupIDs.contains(group.id) } }
    public func profileSummary(for group: RuleGroup) -> String {
        let ps = profilesIncluding(group: group)
        return ps.count == profiles.count ? "All profiles" : (ps.isEmpty ? "No profiles" : ps.map(\.name).joined(separator: ", "))
    }

    public func matchedRule(for c: Connection) -> MatchedRuleInfo {
        let v = c.verdict
        if let id = v.matchedRuleID, let r = rule(id: id) {
            let g = group(id: r.groupID)?.name ?? "Rules"
            return MatchedRuleInfo(title: ruleSentence(r), meta: "\(g), \(Formatting.count(r.matchCount)) matches, since \(Formatting.shortDate(r.createdAt))",
                                   ruleID: r.id, blocklistID: nil, action: r.action)
        }
        if let id = v.matchedBlocklistID, let b = blocklists.first(where: { $0.id == id }) {
            return MatchedRuleInfo(title: v.reason, meta: "Blocklist “\(b.name)”, \(Formatting.count(b.blockedToday)) blocked today", ruleID: nil, blocklistID: id, action: .deny)
        }
        return MatchedRuleInfo(title: v.reason, meta: "No rule, \(mode.longTitle)", ruleID: nil, blocklistID: nil, action: v.action)
    }

    // MARK: - Applications & map

    public func applications(applySearch: Bool = false) -> [ApplicationSummary] {
        var byApp: [String: [Connection]] = [:]
        for c in connections { byApp[c.app.id, default: []].append(c) }
        var out: [ApplicationSummary] = byApp.map { _, cs in
            let app = cs[0].app
            let denied = cs.filter(\.isDenied)
            let deniedCount = denied.reduce(0) { $0 + $1.connectionCount }
            let total = cs.reduce(0) { $0 + $1.connectionCount }
            return ApplicationSummary(app: app, ruleCount: rules(for: app).count, flowCount: cs.count, totalConnections: total,
                                      allowedCount: total - deniedCount, deniedCount: deniedCount,
                                      bytesSent: cs.reduce(0) { $0 + $1.bytesSent }, bytesReceived: cs.reduce(0) { $0 + $1.bytesReceived },
                                      lastSeen: cs.map(\.lastSeen).max(), isLive: cs.contains { $0.isLive }, verdict: aggregate(cs))
        }
        if applySearch {
            let q = searchText.trimmingCharacters(in: .whitespaces).lowercased()
            if !q.isEmpty {
                // A group's name finds its applications.
                let groups = appGroups.filter { $0.name.lowercased().contains(q) }
                out = out.filter { summary in
                    summary.app.name.lowercased().contains(q) || (summary.app.bundleID ?? "").lowercased().contains(q)
                        || groups.contains { $0.contains(summary.app) }
                }
            }
        }
        return out.sorted { ($0.lastSeen ?? .distantPast) > ($1.lastSeen ?? .distantPast) }
    }

    public func rules(for app: AppIdentity) -> [Rule] {
        rules.filter { rule in
            switch rule.condition.app {
            case .any: false
            case .app(let ref): ref.matches(app)
            case .group(let id): appGroups.first { $0.id == id }?.contains(app) ?? false
            case .appleServices: AppleServices.contains(app)
            }
        }
    }

    public func rules(targeting group: AppGroup) -> [Rule] {
        rules.filter { if case .group(let id) = $0.condition.app { id == group.id } else { false } }
    }

    /// The rule that "Allow all" or "Deny all" creates or updates for `app`: any server, any port. Allow covers
    /// outgoing connections only, leaving incoming under the profile's default; Deny covers both directions.
    public func appWideCondition(for app: AppIdentity, action: RuleAction) -> RuleCondition {
        RuleCondition(app: .app(app.ref()), server: .any, port: .any, transport: .any,
                      direction: action == .deny ? .both : .outgoing, interface: .any)
    }

    public func appWideRule(for app: AppIdentity, action: RuleAction) -> Rule? {
        let cond = appWideCondition(for: app, action: action)
        return rules.first { $0.lifetime == .forever && $0.condition == cond && $0.action != .pass }
    }

    public func countryStats(range: TrafficRange = .h24, appID: String? = nil, now: Date = Date()) -> [CountryStat] {
        var acc: [String: CountryStat] = [:]
        for c in connectionsInRange(range, now: now) where appID == nil || c.app.id == appID {
            guard let g = c.endpoint.geo, !g.isLocal else { continue }
            var s = acc[g.countryCode] ?? CountryStat(countryCode: g.countryCode, country: g.country, connections: 0, denied: 0, bytes: 0)
            s.connections += c.connectionCount
            if c.isDenied { s.denied += c.connectionCount }
            s.bytes += c.bytesSent + c.bytesReceived
            acc[g.countryCode] = s
        }
        return acc.values.sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.countryCode < $1.countryCode }
    }

    public func mapPins(range: TrafficRange = .h24, appID: String? = nil, now: Date = Date()) -> [MapPin] {
        var acc: [String: MapPin] = [:]
        for c in connectionsInRange(range, now: now) where appID == nil || c.app.id == appID {
            guard let g = c.endpoint.geo, g.hasCoordinates else { continue }
            var p = acc[g.id] ?? MapPin(id: g.id, city: g.city, region: g.region, country: g.country, countryCode: g.countryCode, latitude: g.latitude, longitude: g.longitude, connections: 0, denied: 0)
            p.connections += c.connectionCount
            if c.isDenied { p.denied += c.connectionCount }
            acc[g.id] = p
        }
        return acc.values.sorted { $0.connections > $1.connections }
    }

    public func connections(inCountry code: String, range: TrafficRange = .h24, appID: String? = nil) -> [Connection] {
        connectionsInRange(range).filter { $0.endpoint.geo?.countryCode == code && (appID == nil || $0.app.id == appID) }
            .sorted { $0.connectionCount > $1.connectionCount }
    }

    // MARK: - Traffic

    public func trafficSeries(for range: TrafficRange, appID: String? = nil, now: Date = Date()) -> [TrafficSample] {
        _ = trafficRevision
        return ledger.series(range, appID: appID, now: now)
    }

    public func trafficReport(range: TrafficRange, appID: String? = nil) -> TrafficReport {
        _ = trafficRevision
        refreshTrafficCache()
        let key = TrafficCache.Key(range: range, appID: appID)
        if let hit = trafficCache.reports[key] { return hit }
        let report = makeTrafficReport(range: range, appID: appID, now: Date())
        trafficCache.reports[key] = report
        return report
    }

    /// Every application with traffic in the range, for rankings by one direction.
    func allApplicationTraffic(range: TrafficRange, appID: String?) -> [AppTraffic] {
        _ = trafficRevision
        refreshTrafficCache()
        return ledger.topApps(range, limit: 500).filter { appID == nil || $0.app.id == appID }
    }

    func browserSites(range: TrafficRange, appID: String?) -> [BrowserSites] {
        BrowserSites.summarize(connectionsInRange(range).filter { appID == nil || $0.app.id == appID })
    }

    public func trafficApplications(range: TrafficRange) -> [AppIdentity] {
        _ = trafficRevision
        refreshTrafficCache()
        if let hit = trafficCache.appChoices[range] { return hit }
        var seen = Set<String>()
        let choices = (ledger.topApps(range, limit: 500).map(\.app) + applications().map(\.app))
            .filter { seen.insert($0.id).inserted }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        trafficCache.appChoices[range] = choices
        return choices
    }

    private func refreshTrafficCache() {
        _ = connections   // subscribe the caller to flow changes even on a cache hit
        if trafficCache.version != dataVersion { trafficCache = TrafficCache(version: dataVersion) }
    }

    func makeTrafficReport(range: TrafficRange, appID: String?, now: Date) -> TrafficReport {
        let since = now.addingTimeInterval(-range.duration)
        let showLocations = settings.showLocations
        var dests: [String: DestinationStat] = [:]
        for c in connectionsSince(since) where appID == nil || c.app.id == appID {
            let host = c.endpoint.displayHost
            var d = dests[host] ?? DestinationStat(host: host, countryCode: showLocations ? (c.endpoint.geo?.countryCode ?? "??") : "??", connections: 0, denied: false)
            d.connections += c.connectionCount
            d.denied = d.denied || c.isDenied
            dests[host] = d
        }
        let top = appID == nil ? ledger.topApps(range, now: now) : ledger.topApps(range, limit: 50, now: now).filter { $0.app.id == appID }
        return TrafficReport(range: range, appID: appID, samples: ledger.series(range, appID: appID, now: now),
                             totals: ledger.totals(range, appID: appID, now: now), topApps: top,
                             topDestinations: dests.values.sorted { $0.connections > $1.connections }.prefix(7).map { $0 },
                             countries: showLocations ? countryStats(range: range, appID: appID, now: now) : [])
    }

    public func recentlyDenied(limit: Int = 3) -> [Connection] {
        connections.filter(\.isDenied).prefix(limit).map { $0 }
    }

    /// Denials inside the window — the menu bar's blocked counter counts connection
    /// records whose last activity is recent, not a cumulative session total.
    public func deniedCount(last interval: TimeInterval, now: Date = Date()) -> Int {
        connections.reduce(0) { total, connection in
            connection.isDenied && now.timeIntervalSince(connection.lastSeen) <= interval ? total + 1 : total
        }
    }

    // MARK: - Blocklists

    public func checkBlocklists(_ query: String) -> BlocklistCheck {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return .empty }
        let isIP = IPAddress(q) != nil
        func hit(in list: Blocklist) -> BlocklistEntry? {
            let single = Blocklist(name: list.name, source: list.source, entries: list.entries)
            guard let h = BlocklistIndex(lists: [single]).match(host: isIP ? nil : q, ip: isIP ? q : nil) else { return nil }
            return list.entries.first { $0.value == h.entry }
        }
        for list in blocklists where list.isEnabled { if let e = hit(in: list) { return .blocked(listName: list.name, entry: e.value) } }
        for list in blocklists where !list.isEnabled { if hit(in: list) != nil { return .onDisabledList(listName: list.name) } }
        return .clear
    }

    public func profileSummary(for list: Blocklist) -> String {
        let ps = profiles.filter { $0.enabledBlocklistIDs.contains(list.id) }
        return ps.count == profiles.count ? "All profiles" : (ps.isEmpty ? "No profiles" : ps.map(\.name).joined(separator: ", "))
    }
    public func exceptions(for list: Blocklist) -> [Rule] { rules.filter { $0.exceptionForBlocklistID == list.id } }

    public var blocklistTotals: (lists: Int, activeEntries: Int, blockedToday: Int) {
        let on = blocklists.filter(\.isEnabled)
        return (blocklists.count, on.reduce(0) { $0 + $1.entryCount }, on.reduce(0) { $0 + $1.blockedToday })
    }
}
