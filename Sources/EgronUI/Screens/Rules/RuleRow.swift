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
    /// Set when the list is grouped by application (see `RuleRow.grouped(byApplication:)`).
    var group: AppBlock? = nil
    /// Set for a separator's header row, which is not a rule.
    var separator: SeparatorHeader? = nil
    /// The place in the evaluation order, from 1, while rules are read top to bottom.
    var position: Int? = nil
    /// The separator a row sits under, and its color for the row's stripe.
    var separatorID: UUID? = nil
    var separatorColor: GroupColor? = nil
    /// Its separator is switched off.
    var isSuspended = false

    var id: UUID { rule.id }
    var isBlocklist: Bool { blocklist != nil }
    /// A collapsed application block: one row that stands for its rules and is not a rule itself.
    var isCollapsed: Bool { group?.hidden != nil }
    var enabledSort: Int { rule.isEnabled ? 1 : 0 }
    var actionSort: String { rule.action.rawValue }
    var directionSort: String { rule.condition.direction.rawValue }
    var matchCount: Int { rule.matchCount }
    var lastMatchedSort: Date { rule.lastMatchedAt ?? .distantPast }
    /// True when the rule is switched on but its group is off, so it is not in force.
    var isInert: Bool { !rule.isEnabled || !groupIsEnabled || isSuspended }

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
                           appName: r.isNamedForAnyApp ? r.name : RuleText.appName(r.condition.app, appGroups: appGroups),
                           serverText: serverText(r.condition.server), portText: portText(r.condition),
                           lifetimeText: r.lifetime.title, suggestion: suggestions[r.id],
                           traffic: traffic[r.id], isSuspended: ruleSeparators.holder(for: r)?.isActive == false)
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

    /// Subscribed blocklists dressed up as "deny, Any app" pseudo-rules, named after the list, so the
    /// rule list shows every blocker in one place. Their
    /// id is the blocklist id, so table actions must branch on `isBlocklist`.
    func blocklistRuleRows() -> [RuleRow] {
        blocklists.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }.map { list in
            let rule = Rule(id: list.id, name: list.name,
                            notes: "Subscribed blocklist with \(Formatting.count(list.entryCount)) entries, managed on the Blocklists screen.",
                            action: .deny, condition: RuleCondition(direction: list.hasAddressEntries ? .both : .outgoing), isEnabled: list.isEnabled,
                            createdAt: list.updatedAt, lastMatchedAt: list.blockedToday > 0 ? list.updatedAt : nil,
                            matchCount: list.blockedToday, groupID: Self.blocklistsRowGroupID)
            return RuleRow(rule: rule, groupName: "Blocklists", groupColor: .red, groupIsEnabled: true,
                           appName: list.name, serverText: "\(Formatting.count(list.entryCount)) entries",
                           portText: "Any", lifetimeText: "Forever", suggestion: nil, blocklist: list,
                           isSuspended: ruleSeparators.holder(of: list.id)?.isActive == false)
        }
    }

    /// Not a real group — only the colour-dot and reorder guard in the table care.
    static let blocklistsRowGroupID = UUID(uuidString: "00000000-0000-0000-0000-e6b10c6b1157")!
}

/// A rule's place in its application's block. Grouping is view-level only: rules keep their real rule group,
/// order and drag behaviour.
struct AppBlock: Hashable {
    /// The block's first row, which alone names the application.
    var isFirst: Bool
    var isLast = true
    /// Every other block has a background, so one application's rules read as one piece.
    var isShaded = false
    /// An application with one rule is an ordinary row, not a block to open and close.
    var isSingle = false
    /// The program inside the application the rule is for, when that is not its main program.
    var via: String?
    var key: String
    /// How many rules a collapsed block holds; nil while it is open.
    var hidden: Int?
    /// The rules a collapsed block stands for.
    var hiddenIDs: [UUID]? = nil

    /// A named rule for any app is listed under its own name, so it is not part of the "Any app" block.
    static func key(for rule: Rule) -> String {
        rule.isNamedForAnyApp ? "rule:\(rule.id.uuidString)" : key(for: rule.condition.app)
    }

    /// What a block stands for. A rule made for a program inside an application belongs to that application,
    /// whether it identifies it by signature or by path. A tool bundled with an application stays on its own.
    static func key(for matcher: AppMatcher) -> String {
        switch matcher {
        case .any: return "any"
        case .appleServices: return "apple-services"
        case .group(let id): return "group:\(id.uuidString)"
        case .app(let ref):
            if let bundleID = ref.bundleID, !bundleID.isEmpty { return "app:\(bundleID)" }
            guard let path = ref.path, !path.isEmpty else { return "name:\(ref.name)" }
            if let owner = AppIdentityResolver.owningApplication(executablePath: path) { return "app:\(owner.bundleID)" }
            return "path:\(path)"
        }
    }

    static func via(for matcher: AppMatcher) -> String? {
        guard case .app(let ref) = matcher, let path = ref.path, !path.isEmpty,
              AppIdentityResolver.owningApplication(executablePath: path)?.isMain == false else { return nil }
        return (path as NSString).lastPathComponent
    }
}

extension RuleRow {
    /// Orders rows as one block per application: those the user placed, then the rest by name, with rules that are not about
    /// one application first.
    /// Inside a block rows keep their order. Blocklist pseudo-rows stay on top, untouched.
    static func grouped(byApplication rows: [RuleRow], collapsed: Set<String> = [], keyPrefix: String = "",
                        order: [String] = [], split: [UUID: String] = [:]) -> [RuleRow] {
        let blocklists = rows.filter(\.isBlocklist)
        let blocks = Dictionary(grouping: rows.filter { !$0.isBlocklist }) { split[$0.id] ?? AppBlock.key(for: $0.rule) }
        let isSingleApp = { (row: RuleRow) in if case .app = row.rule.condition.app { true } else { false } }
        let ordered = blocks.sorted { a, b in
            // Applications the user placed come first, in that order.
            let (i, j) = (order.firstIndex(of: a.key) ?? order.count, order.firstIndex(of: b.key) ?? order.count)
            if i != j { return i < j }
            let (x, y) = (a.value[0], b.value[0])
            if isSingleApp(x) != isSingleApp(y) { return !isSingleApp(x) }
            let names = x.appName.localizedCaseInsensitiveCompare(y.appName)
            return names == .orderedSame ? a.key < b.key : names == .orderedAscending
        }
        var blockCount = 0
        return blocklists + ordered.flatMap { block -> [RuleRow] in
            let (application, members) = block
            // One application may have a block in several sections; each keeps its own identity and state.
            let key = keyPrefix + application
            let isSingle = members.count == 1
            if !isSingle { blockCount += 1 }
            let isShaded = !isSingle && !blockCount.isMultiple(of: 2)
            if !isSingle, collapsed.contains(key) { return [collapsedRow(members, key: key, isShaded: isShaded)] }
            return members.enumerated().map { index, row in
                var row = row
                row.group = AppBlock(isFirst: index == 0, isLast: index == members.count - 1, isShaded: isShaded,
                                     isSingle: isSingle, via: AppBlock.via(for: row.rule.condition.app), key: key)
                return row
            }
        }
    }

    /// The stand-in has an id and group of its own, so selecting it never edits or deletes a hidden rule.
    static func collapsedRow(_ members: [RuleRow], key: String, isShaded: Bool) -> RuleRow {
        let first = members[0]
        let id = stableUUID(key)
        let rule = Rule(id: id, action: .allow, condition: RuleCondition(app: first.rule.condition.app), createdAt: .distantPast,
                        groupID: id)
        return RuleRow(rule: rule, groupName: "", groupColor: .gray, groupIsEnabled: true, appName: first.appName,
                       serverText: "", portText: "", lifetimeText: "", suggestion: nil,
                       group: AppBlock(isFirst: true, isShaded: isShaded, key: key, hidden: members.count,
                                       hiddenIDs: members.map(\.id)))
    }

    /// Two FNV-1a hashes of the key give the same row identity across rebuilds.
    static func stableUUID(_ key: String) -> UUID {
        func fnv(_ seed: UInt64) -> String {
            String(format: "%016llx", key.utf8.reduce(seed) { ($0 ^ UInt64($1)) &* 0x100000001b3 })
        }
        let hex = Array(fnv(0xcbf29ce484222325) + fnv(0x84222325cbf29ce4))
        let parts = [0..<8, 8..<12, 12..<16, 16..<20, 20..<32].map { String(hex[$0]) }
        return UUID(uuidString: parts.joined(separator: "-"))!
    }
}

extension Rule {
    var isNamedForAnyApp: Bool {
        if case .any = condition.app { !name.trimmingCharacters(in: .whitespaces).isEmpty } else { false }
    }
}
