import Foundation
import EgronCore

/// How far back the Trackers report looks. "All history" is everything Egron keeps (Settings, History).
nonisolated public enum TrackerReportRange: String, CaseIterable, Identifiable, Hashable, Sendable {
    case h1, h24, d7, d30, all
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .h1: "Last hour"; case .h24: "Last 24 hours"; case .d7: "Last 7 days"; case .d30: "Last 30 days"; case .all: "All history"
        }
    }
    public var duration: TimeInterval? {
        switch self { case .h1: 3600; case .h24: 86_400; case .d7: 604_800; case .d30: 2_592_000; case .all: nil }
    }
}

/// One tracker host one app contacted. Counts are connections, split by each connection's current verdict, which
/// `scheduleVerdictReevaluation()` updates when rules or lists change, so it is not always the decision made at the time.
nonisolated public struct TrackerContact: Identifiable, Hashable, Sendable {
    public var host: String
    public var tracker: TrackerCatalog.Tracker
    /// The catalog domain `host` falls under (rules made by the report target it).
    public var domain: String
    public var allowed: Int
    public var blocked: Int
    public var lastSeen: Date
    public var id: String { host }
    public var connections: Int { allowed + blocked }

    mutating func record(_ c: Connection) {
        if c.isDenied { blocked += c.connectionCount } else { allowed += c.connectionCount }
        lastSeen = max(lastSeen, c.lastSeen)
    }
}

nonisolated public struct AppTrackers: Identifiable, Hashable, Sendable {
    public var app: AppIdentity
    /// Most connections first.
    public var contacts: [TrackerContact]
    public var id: String { app.id }
    public var trackerCount: Int { Set(contacts.map(\.tracker.id)).count }
    public var companies: [String] { Array(Set(contacts.map(\.tracker.company))).sorted { $0.localizedStandardCompare($1) == .orderedAscending } }
    public var allowed: Int { contacts.reduce(0) { $0 + $1.allowed } }
    public var blocked: Int { contacts.reduce(0) { $0 + $1.blocked } }
    public var connections: Int { allowed + blocked }
    public var lastSeen: Date { contacts.map(\.lastSeen).max() ?? .distantPast }
}

nonisolated public struct CompanyTrackers: Identifiable, Hashable, Sendable {
    public struct Contact: Identifiable, Hashable, Sendable {
        public var app: AppIdentity
        public var contact: TrackerContact
        public var id: String { "\(app.id)|\(contact.host)" }
    }
    public var company: String
    /// Most connections first.
    public var contacts: [Contact]
    public var id: String { company }
    public var trackers: [String] { Array(Set(contacts.map(\.contact.tracker.name))).sorted { $0.localizedStandardCompare($1) == .orderedAscending } }
    public var appCount: Int { Set(contacts.map(\.app.id)).count }
    public var allowed: Int { contacts.reduce(0) { $0 + $1.contact.allowed } }
    public var blocked: Int { contacts.reduce(0) { $0 + $1.contact.blocked } }
    public var connections: Int { allowed + blocked }
    public var lastSeen: Date { contacts.map(\.contact.lastSeen).max() ?? .distantPast }
}

nonisolated public struct TrackerReport: Hashable, Sendable {
    /// Most connections first.
    public var apps: [AppTrackers] = []
    public var companies: [CompanyTrackers] = []
    public var isEmpty: Bool { apps.isEmpty }
}

/// Whether an app's trackers are blocked by rules from the Trackers report.
nonisolated public struct TrackerBlocking: Hashable, Sendable {
    /// Domains apps do not need that the app contacted, and how many of them have a deny rule from the report.
    public var blockable: Int
    public var blocked: Int
    /// Contacted trackers apps need (push notifications, opening shared links), which the switch leaves alone.
    public var needed: [String]
    public var isOn: Bool { blockable > 0 && blocked == blockable }
}

struct TrackerReportCache {
    var version = -1
    var reports: [TrackerReportRange: TrackerReport] = [:]
}

extension AppModel {
    // MARK: - Known Trackers list

    public var trackerList: Blocklist? { blocklists.first { $0.id == TrackerCatalog.listID } }
    public var hasTrackerList: Bool { trackerList != nil }

    /// Whether the list blocks now: it is turned on and the active profile uses it (what `RuleEngine` checks).
    public var isTrackerListBlocking: Bool {
        guard let list = trackerList, list.isEnabled else { return false }
        return activeProfile?.enabledBlocklistIDs.contains(list.id) ?? true
    }

    /// Turns the Known Trackers list on or off. Turning it on creates it (in every profile) if it was never added,
    /// and adds it to the active profile if that profile left it out.
    public func setTrackerListEnabled(_ enabled: Bool) {
        if let list = trackerList {
            if list.isEnabled != enabled { toggleBlocklist(list.id) }
            if enabled, let p = activeProfile, !p.enabledBlocklistIDs.contains(list.id) { setBlocklist(list.id, enabled: true, in: p.id) }
        } else if enabled, !trackerCatalog.isEmpty {
            insertTrackerList()
            pushConfiguration()
        }
    }

    /// Answers the one-time offer to block known trackers.
    public func acceptTrackerListOffer() {
        setTrackerListEnabled(true)
        declineTrackerListOffer()
    }

    public func declineTrackerListOffer() {
        trackerListOfferPending = false
        persist(.setting(StoreKey.trackerListOffered, "1"))
    }

    func insertTrackerList() {
        let list = trackerCatalog.makeList(enabled: true, updatedAt: clock(), sortOrder: (blocklists.map(\.sortOrder).min() ?? 1) - 1)
        blocklists.append(list)
        persist(.blocklist(list, withEntries: true))
        for i in profiles.indices {
            profiles[i].enabledBlocklistIDs.insert(list.id)
            persist(.profiles([profiles[i]]))
        }
        persist(.setting(StoreKey.trackerListOffered, "1"))
    }

    /// After an update brings a different catalog, the installed list takes its entries; whether it is on, its place
    /// in the list and its exceptions stay as they were. The entries themselves are compared, so a catalog that
    /// changed without a new `version` is still picked up.
    func refreshTrackerList() {
        guard !trackerCatalog.isEmpty, let i = blocklists.firstIndex(where: { $0.id == TrackerCatalog.listID }) else { return }
        let entries = trackerCatalog.blocklistEntries
        guard blocklists[i].source != .builtIn(version: trackerCatalog.version)
                || Set(blocklists[i].entries) != Set(entries) else { return }
        blocklists[i].source = .builtIn(version: trackerCatalog.version)
        blocklists[i].name = TrackerCatalog.listName
        blocklists[i].summary = TrackerCatalog.listSummary
        blocklists[i].entries = entries
        blocklists[i].updatedAt = clock()
        persist(.blocklist(blocklists[i], withEntries: true))
        pushConfiguration()
    }

    // MARK: - Report

    /// Stored connections to known trackers in `range`, grouped by app and by company. Cached until the history
    /// changes; reading it subscribes the view to `trafficRevision`.
    public func trackerReport(range: TrackerReportRange) -> TrackerReport {
        _ = trafficRevision
        if trackerCache.version != dataVersion { trackerCache = TrackerReportCache(version: dataVersion) }
        if let hit = trackerCache.reports[range] { return hit }
        let report = makeTrackerReport(range: range, now: clock())
        trackerCache.reports[range] = report
        return report
    }

    func makeTrackerReport(range: TrackerReportRange, now: Date) -> TrackerReport {
        guard !trackerCatalog.isEmpty else { return TrackerReport() }
        let flows = range.duration.map { connectionsSince(now.addingTimeInterval(-$0)) } ?? connections[...]
        var byApp: [String: (app: AppIdentity, contacts: [String: TrackerContact])] = [:]
        var matches: [String: TrackerCatalog.Match?] = [:]
        for c in flows where c.direction == .outgoing {
            guard let host = c.endpoint.host else { continue }
            if matches[host] == nil { matches[host] = .some(trackerCatalog.match(host: host)) }
            guard let match = matches[host] ?? nil else { continue }
            let key = DomainName.normalize(host)
            byApp[c.app.id, default: (c.app, [:])].contacts[key, default: TrackerContact(
                host: key, tracker: match.tracker, domain: match.domain, allowed: 0, blocked: 0, lastSeen: c.lastSeen)].record(c)
        }
        func busiest(_ a: TrackerContact, _ b: TrackerContact) -> Bool {
            a.connections != b.connections ? a.connections > b.connections : a.host < b.host
        }
        let apps = byApp.values.map { AppTrackers(app: $0.app, contacts: $0.contacts.values.sorted(by: busiest)) }
            .sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.app.name < $1.app.name }
        var byCompany: [String: [CompanyTrackers.Contact]] = [:]
        for a in apps { for c in a.contacts { byCompany[c.tracker.company, default: []].append(.init(app: a.app, contact: c)) } }
        let companies = byCompany.map { name, contacts in
            CompanyTrackers(company: name, contacts: contacts.sorted { busiest($0.contact, $1.contact) })
        }
        .sorted { $0.connections != $1.connections ? $0.connections > $1.connections : $0.company < $1.company }
        return TrackerReport(apps: apps, companies: companies)
    }

    // MARK: - Blocking an app's trackers

    /// The rule group that holds the deny rules the Trackers report makes, the same on every Mac.
    public static let blockedTrackersGroupID = UUID(uuidString: "7AC4E125-0001-4000-8000-00000000B10C")!

    /// Every tracker domain `app` contacted in the stored history, minus those apps need.
    func trackerDomains(for app: AppIdentity) -> (blockable: [String], needed: [String]) {
        let report = trackerReport(range: .all)
        guard let entry = report.apps.first(where: { $0.app.id == app.id }) else { return ([], []) }
        let blockable = Set(entry.contacts.filter { !$0.tracker.isNeeded }.map(\.domain))
        let needed = Set(entry.contacts.filter(\.tracker.isNeeded).map(\.tracker.name))
        return (blockable.sorted(), needed.sorted())
    }

    func trackerRules(for app: AppIdentity) -> [Rule] {
        rules.filter { r in
            guard r.groupID == Self.blockedTrackersGroupID, r.action == .deny, case .app(let ref) = r.condition.app else { return false }
            return ref.matches(app)
        }
    }

    public func trackerBlocking(for app: AppIdentity) -> TrackerBlocking {
        let domains = trackerDomains(for: app)
        let covered = Set(trackerRules(for: app).filter(\.isEnabled).compactMap { r -> String? in
            if case .domain(let d) = r.condition.server { d } else { nil }
        })
        return TrackerBlocking(blockable: domains.blockable.count, blocked: domains.blockable.filter(covered.contains).count,
                               needed: domains.needed)
    }

    /// On: a deny rule for each tracker domain the app contacted (except those apps need), in the "Blocked Trackers"
    /// group. Off: removes those rules.
    public func setTrackersBlocked(_ blocked: Bool, for app: AppIdentity) {
        guard blocked else {
            let existing = trackerRules(for: app)
            guard !existing.isEmpty else { return }
            let ids = Set(existing.map(\.id))
            rules.removeAll { ids.contains($0.id) }
            if let id = selectedRuleID, ids.contains(id) { selectedRuleID = nil }
            persist(.deleteRules(Array(ids)))
            pushConfiguration()
            return
        }
        ensureBlockedTrackersGroup()
        addTrackerRules(for: app, enablingExisting: true)
    }

    /// Keeps the switch true to its word: an app whose trackers are blocked gets a rule for each tracker domain it
    /// contacted since (the attempt itself went through, or was caught by a blocklist). A domain that already has a
    /// rule is left alone, so turning one rule off is how to let a single tracker through. Runs once a minute.
    func extendTrackerBlocks() {
        let groupID = Self.blockedTrackersGroupID
        guard groups.first(where: { $0.id == groupID })?.isEnabled == true,
              rules.contains(where: { $0.groupID == groupID && $0.isEnabled }) else { return }
        for entry in trackerReport(range: .all).apps where trackerRules(for: entry.app).contains(where: \.isEnabled) {
            addTrackerRules(for: entry.app, enablingExisting: false)
        }
    }

    private func addTrackerRules(for app: AppIdentity, enablingExisting: Bool) {
        let groupID = Self.blockedTrackersGroupID
        let existing = trackerRules(for: app)
        let catalog = trackerCatalog
        var added: [Rule] = [], enabled: [Rule] = []
        var next = (rules.filter { $0.groupID == groupID }.map(\.sortOrder).max() ?? -1) + 1
        for domain in trackerDomains(for: app).blockable {
            if var rule = existing.first(where: { $0.condition.server == .domain(domain) }) {
                if enablingExisting, !rule.isEnabled { rule.isEnabled = true; enabled.append(rule) }
                continue
            }
            let company = catalog.match(host: domain)?.tracker.company
            var rule = Rule(notes: company.map { "Tracker of \($0), blocked from the Trackers report." } ?? "Blocked from the Trackers report.",
                            action: .deny,
                            condition: RuleCondition(app: .app(app.ref()), server: .domain(domain), direction: .outgoing),
                            createdAt: clock(), groupID: groupID)
            rule.sortOrder = next
            next += 1
            added.append(rule)
        }
        for r in enabled { if let i = rules.firstIndex(where: { $0.id == r.id }) { rules[i] = r } }
        rules.append(contentsOf: added)
        guard !added.isEmpty || !enabled.isEmpty else { return }
        persist(.rules(added + enabled))
        pushConfiguration()
    }

    /// The group is created turned on in every profile. After that only the active profile is touched, so a profile
    /// where the user turned the group off keeps that choice.
    private func ensureBlockedTrackersGroup() {
        let id = Self.blockedTrackersGroupID
        if let i = groups.firstIndex(where: { $0.id == id }) {
            if !groups[i].isEnabled { groups[i].isEnabled = true; persist(.groups([groups[i]])) }
            if let i = profiles.firstIndex(where: { $0.id == activeProfileID }), profiles[i].enabledGroupIDs.insert(id).inserted {
                persist(.profiles([profiles[i]]))
            }
        } else {
            let g = RuleGroup(id: id, name: "Blocked Trackers", color: .red, sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
            groups.append(g)
            persist(.groups([g]))
            for i in profiles.indices where profiles[i].enabledGroupIDs.insert(id).inserted { persist(.profiles([profiles[i]])) }
        }
    }
}
