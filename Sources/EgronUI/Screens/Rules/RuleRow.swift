import SwiftUI
import EgronCore

enum RulesScope: Hashable {
    case all
    case group(UUID)
    /// A smart list (Active, Denied, …) — a view over the same rules,
    /// not a different set of them.
    case smart(RuleSmartList)
}

enum ActionFilter: String, CaseIterable, Identifiable {
    case all, allow, deny, ask
    var id: String { rawValue }
    var title: String { self == .all ? "All" : rawValue.capitalized }
    func accepts(_ action: RuleAction) -> Bool {
        switch self {
        case .all: true
        case .allow: action == .allow
        case .deny: action == .deny
        case .ask: action == .ask
        }
    }
}

enum QuickFilter: String, CaseIterable, Identifiable {
    case none, suggestions, disabled, temporary, priority, unapproved
    var id: String { rawValue }
    var title: String {
        switch self {
        case .none: "All Rules"
        case .suggestions: "With Tidy Up Suggestions"
        case .disabled: "Turned Off"
        case .temporary: "Temporary (Has an Expiry)"
        case .priority: "Priority Rules"
        case .unapproved: "Unapproved (Auto-Made)"
        }
    }
    var symbolName: String {
        switch self {
        case .none: "list.bullet"
        case .suggestions: "wand.and.sparkles"
        case .disabled: "poweroff"
        case .temporary: "clock"
        case .priority: "arrow.up.to.line"
        case .unapproved: "hand.raised"
        }
    }
}

struct RuleRow: Identifiable {
    let rule: Rule
    let groupName: String
    let groupColor: GroupColor
    let groupIsEnabled: Bool
    let appName: String
    let serverText: String
    let portText: String
    let lifetimeText: String
    let suggestion: RuleSuggestionKind?
    /// Live traffic for this rule while its verdict is being watched; nil when no listed
    /// connection ever matched it.
    var traffic: RuleTraffic? = nil
    /// Set for the pseudo-rows that show subscribed
    /// blocklists inside the rule list. They are not rules.
    var blocklist: Blocklist? = nil
    /// Set on the synthesized header rows that stand for an application section
    /// (see `RuleRow.grouped(byApplication:)`). They are not rules either.
    var section: RuleSection? = nil

    var id: UUID { rule.id }
    var isBlocklist: Bool { blocklist != nil }
    var isSection: Bool { section != nil }
    var enabledSort: Int { rule.isEnabled ? 1 : 0 }
    var actionSort: String { rule.action.rawValue }
    var directionSort: String { rule.condition.direction.rawValue }
    var matchCount: Int { rule.matchCount }
    var lastMatchedSort: Date { rule.lastMatchedAt ?? .distantPast }
    /// True when the rule is switched on but its group is off, so it is not in force.
    var isInert: Bool { !rule.isEnabled || !groupIsEnabled }

    func matches(search query: String) -> Bool {
        let fields = [rule.name, rule.notes, appName, serverText, portText, groupName, lifetimeText,
                      rule.condition.server.kindTitle, rule.action.title, suggestion?.tag ?? ""]
        return fields.contains { $0.localizedCaseInsensitiveContains(query) }
    }
}

/// One second's traffic attributed to a single rule (bytes per second, up and down).
public struct RuleRate: Hashable, Sendable {
    public var up: Double
    public var down: Double
    public init(up: Double = 0, down: Double = 0) { self.up = up; self.down = down }
}

/// What the monitor currently shows for one rule: every listed connection its verdict
/// matched, summed, plus this second's rates. View-layer aggregation — nothing here is
/// persisted or fed back to the engine.
public struct RuleTraffic: Hashable, Sendable {
    public var sent: UInt64 = 0
    public var received: UInt64 = 0
    public var connections: Int = 0
    public var flows: Int = 0
    public var lastSeen: Date = .distantPast
    public var rateUp: Double = 0
    public var rateDown: Double = 0
    /// True while at least one connection this rule matched is still listed.
    public var isActive: Bool { flows > 0 }
}

extension AppModel {
    /// Every rule in manual order (group order, then each group's own order), with display values.
    func ruleRows(suggestions: [UUID: RuleSuggestionKind]) -> [RuleRow] {
        let orderedGroups = groups.sorted { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.name < $1.name }
        var ordered: [Rule] = orderedGroups.flatMap { rules(in: $0) }
        let known = Set(ordered.map(\.id))
        ordered += rules.filter { !known.contains($0.id) }
        let byID = Dictionary(groups.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        let traffic = ruleTrafficSummary()
        return ordered.map { r in
            let g = byID[r.groupID]
            return RuleRow(rule: r, groupName: g?.name ?? "No group", groupColor: g?.color ?? .gray, groupIsEnabled: g?.isEnabled ?? false,
                           appName: RuleText.appName(r.condition.app, appGroups: appGroups),
                           serverText: r.condition.server.phrase, portText: RuleText.port(r.condition),
                           lifetimeText: r.lifetime.title, suggestion: suggestions[r.id],
                           traffic: traffic[r.id])
        }
    }

    var suggestionKinds: [UUID: RuleSuggestionKind] {
        Dictionary(ruleSuggestions.map { ($0.ruleID, $0.kind) }, uniquingKeysWith: { a, _ in a })
    }

    /// Sums the listed connections per matched rule and folds in this second's rates.
    /// Runs once per table rebuild over the monitor list — cheap enough to stay derived.
    func ruleTrafficSummary() -> [UUID: RuleTraffic] {
        var out: [UUID: RuleTraffic] = [:]
        for c in connections {
            guard let ruleID = c.verdict.matchedRuleID else { continue }
            var t = out[ruleID] ?? RuleTraffic()
            t.sent &+= c.bytesSent
            t.received &+= c.bytesReceived
            t.connections += c.connectionCount
            t.flows += 1
            if c.lastSeen > t.lastSeen { t.lastSeen = c.lastSeen }
            out[ruleID] = t
        }
        for (id, rate) in ruleRates { out[id]?.rateUp = rate.up; out[id]?.rateDown = rate.down }
        return out
    }

    /// Subscribed blocklists dressed up as "deny, Any app" pseudo-rules so the
    /// rule list shows every blocker in one place. Their
    /// id is the blocklist id, so table actions must branch on `isBlocklist`.
    func blocklistRuleRows() -> [RuleRow] {
        blocklists.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }.map { list in
            let rule = Rule(id: list.id, name: list.name,
                            notes: "Subscribed blocklist with \(Formatting.count(list.entryCount)) entries, managed on the Blocklists screen.",
                            action: .deny, condition: RuleCondition(), isEnabled: list.isEnabled,
                            createdAt: list.updatedAt, lastMatchedAt: list.blockedToday > 0 ? list.updatedAt : nil,
                            matchCount: list.blockedToday, groupID: Self.blocklistsRowGroupID)
            return RuleRow(rule: rule, groupName: "Blocklists", groupColor: .red, groupIsEnabled: true,
                           appName: "Any app", serverText: "\(Formatting.count(list.entryCount)) entries",
                           portText: "Any", lifetimeText: "Forever", suggestion: nil, blocklist: list)
        }
    }

    /// Not a real group — only the colour-dot and reorder guard in the table care.
    static let blocklistsRowGroupID = UUID(uuidString: "00000000-0000-0000-0000-e6b10c6b1157")!
}

/// One application's rules gathered under a collapsed header row. A section is a
/// view-level grouping only: its rules keep their real group, order and drag
/// behaviour — nothing about the stored rules changes when sections expand or collapse.
struct RuleSection: Identifiable, Hashable {
    /// What the section stands for, independent of where its rules sit (a rule
    /// group never splits a section: the same app stays together across groups).
    let key: String
    let title: String
    let count: Int
    let isExpanded: Bool
    let matcher: AppMatcher
    /// Deterministic stand-in rule id for the header row, so table selection and
    /// row identity survive rebuilds.
    let standInID: UUID

    var id: String { key }

    static func key(for matcher: AppMatcher) -> String {
        switch matcher {
        case .any: return "any"
        case .appleServices: return "apple-services"
        case .group(let id): return "group:\(id.uuidString)"
        case .app(let ref):
            if let bundleID = ref.bundleID, !bundleID.isEmpty { return "app:\(bundleID)" }
            if let path = ref.path, !path.isEmpty { return "path:\(path)" }
            return "name:\(ref.name)"
        }
    }
}

extension RuleRow {
    /// Splits flat rows into per-application sections: a header per app in order
    /// of first appearance, and — when the section is expanded or `forceExpanded`
    /// (an active search, so matches are visible) — that app's rules right below
    /// its header. Blocklist pseudo-rows are not app rules; they stay on top, untouched.
    static func grouped(byApplication rows: [RuleRow], expandedKeys: Set<String>, forceExpanded: Bool) -> [RuleRow] {
        var leading: [RuleRow] = []
        var order: [String] = []
        var titles: [String: String] = [:]
        var matchers: [String: AppMatcher] = [:]
        var members: [String: [RuleRow]] = [:]
        for row in rows {
            guard !row.isBlocklist else { leading.append(row); continue }
            let matcher = row.rule.condition.app
            let key = RuleSection.key(for: matcher)
            if matchers[key] == nil {
                order.append(key); titles[key] = row.appName; matchers[key] = matcher; members[key] = []
            }
            members[key]!.append(row)
        }
        var out = leading
        for key in order {
            guard let matcher = matchers[key], let title = titles[key] else { continue }
            let isExpanded = forceExpanded || expandedKeys.contains(key)
            let section = RuleSection(key: key, title: title, count: members[key]?.count ?? 0,
                                      isExpanded: isExpanded, matcher: matcher, standInID: stableUUID(key))
            out.append(headerRow(for: section))
            if isExpanded { out.append(contentsOf: members[key] ?? []) }
        }
        return out
    }

    /// The header row for a section: a stand-in rule so the table renders it like any other row.
    static func headerRow(for section: RuleSection) -> RuleRow {
        let rule = Rule(id: section.standInID, name: section.title, notes: "", action: .allow,
                        condition: RuleCondition(app: section.matcher), isEnabled: true, createdAt: .distantPast,
                        lastMatchedAt: nil, matchCount: 0, groupID: sectionsRowGroupID)
        return RuleRow(rule: rule, groupName: "", groupColor: .gray, groupIsEnabled: true,
                       appName: section.title, serverText: "", portText: "", lifetimeText: "",
                       suggestion: nil, section: section)
    }

    /// Not a real group — the stand-in rule of a section header needs some group id,
    /// and this sentinel keeps it out of every real group's counts and re-order guards.
    static let sectionsRowGroupID = UUID(uuidString: "00000000-0000-0000-0000-00000e5e911e")!

    /// Two FNV-1a hashes of the key give a stable row identity across rebuilds
    /// (selection survives a refresh). Collisions across a few hundred sections
    /// are not a practical concern.
    static func stableUUID(_ key: String) -> UUID {
        func fnv(_ s: String, _ seed: UInt64) -> UInt64 {
            var h = seed
            for b in s.utf8 { h = (h ^ UInt64(b)) &* 0x100000001b3 }
            return h
        }
        var bytes = [UInt8](repeating: 0, count: 16)
        let h1 = fnv(key, 0xcbf29ce484222325)
        let h2 = fnv(key, 0x84222325cbf29ce4)
        for i in 0..<8 { bytes[i] = UInt8((h1 >> (UInt64(7 - i) * 8)) & 0xff) }
        for i in 0..<8 { bytes[8 + i] = UInt8((h2 >> (UInt64(7 - i) * 8)) & 0xff) }
        return UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                           bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]))
    }
}
