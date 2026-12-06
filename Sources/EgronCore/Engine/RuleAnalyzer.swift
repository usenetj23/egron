import Foundation

public enum RuleSuggestionKind: String, Sendable, Hashable, Codable {
    /// Every connection this rule matches is already decided the same way by a broader rule.
    case redundant
    case appMissing
    /// No match for 90 days.
    case unused
    /// Pinned to a program by path, and the program now at that path is different code (`AppRef.pinnedHash`).
    case programChanged

    public var tag: String {
        switch self {
        case .redundant: "Redundant"; case .appMissing: "App missing"; case .unused: "Unused 90 d"; case .programChanged: "Program changed"
        }
    }
}

public struct RuleSuggestion: Sendable, Hashable, Identifiable {
    public var ruleID: UUID
    public var kind: RuleSuggestionKind
    /// For `.redundant`: the rule that goes on deciding the same connections once this one is gone.
    public var coveredBy: UUID? = nil
    public var id: String { "\(ruleID)-\(kind.rawValue)" }
}

/// Housekeeping analysis behind "Tidy Up", plus the plain-language "How this rule is evaluated" text.
public enum RuleAnalyzer {
    /// `appInstalled` reports whether a rule's app still exists, and `codeHash` the code directory hash of the file
    /// at a path now; both injectable for tests. Deleting every rule reported as redundant changes no verdict.
    public static func suggestions(rules: [Rule], groups: [RuleGroup], profiles: [Profile] = [],
                                   blocked: BlocklistIndex = BlocklistIndex(lists: []), now: Date = Date(), appInstalled: (AppRef) -> Bool = defaultAppInstalled,
                                   codeHash: (String) -> String? = AppIdentityResolver.codeHash(executablePath:)) -> [RuleSuggestion] {
        var found: [UUID: RuleSuggestion] = [:]
        for r in rules {
            if case .app(let ref) = r.condition.app, !appInstalled(ref) { found[r.id] = .init(ruleID: r.id, kind: .appMissing) }
            else if case .app(let ref) = r.condition.app, ref.identifyBy == .path, let pin = ref.pinnedHash, let path = ref.path,
                    codeHash(path) != pin { found[r.id] = .init(ruleID: r.id, kind: .programChanged) }
            else if let last = r.lastMatchedAt, now.timeIntervalSince(last) > 90 * 86_400 { found[r.id] = .init(ruleID: r.id, kind: .unused) }
        }
        // A rule that may be deleted for another reason must not be the one that makes a rule redundant.
        var redundancy = Redundancy(rules: rules, groups: groups, profiles: profiles, blocked: blocked, now: now,
                                    unavailable: Set(found.keys))
        for (id, cover) in redundancy.findAll() { found[id] = .init(ruleID: id, kind: .redundant, coveredBy: cover) }
        return rules.compactMap { found[$0.id] }
    }

    public static func defaultAppInstalled(_ ref: AppRef) -> Bool {
        guard let path = ref.path else { return true }
        let bundlePath = path.components(separatedBy: ".app/").first.map { path.contains(".app/") ? $0 + ".app" : path } ?? path
        return FileManager.default.fileExists(atPath: bundlePath)
    }

    /// True when `broad` decides every connection `narrow` decides, the same way (same action, not narrower in any
    /// dimension). A priority rule is never covered by one that is not: it also beats blocklists and rules the broader
    /// one loses to.
    public static func covers(_ broad: Rule, _ narrow: Rule) -> Bool {
        broad.condition != narrow.condition && decidesAlike(broad, narrow)
    }

    /// `covers`, or the very same condition twice.
    static func decidesAlike(_ broad: Rule, _ narrow: Rule) -> Bool {
        guard broad.action == narrow.action, broad.exceptionForBlocklistID == nil,
              broad.isPriority || !narrow.isPriority else { return false }
        let b = broad.condition, n = narrow.condition
        let appOK: Bool
        switch (b.app, n.app) {
        case (.any, _): appOK = true
        case (.app(let x), .app(let y)):
            appOK = x.isSameApp(as: y) && x.identifyBy == y.identifyBy && (x.pinnedHash == nil || x.pinnedHash == y.pinnedHash)
        case (.group(let x), .group(let y)): appOK = x == y
        case (.appleServices, .appleServices): appOK = true
        default: appOK = false
        }
        let serverOK: Bool
        switch (b.server, n.server) {
        case (.any, _): serverOK = true
        case (.domain(let d), .domain(let e)): serverOK = DomainName.matches(host: e, domain: d)
        case (.domain(let d), .host(let h)): serverOK = DomainName.matches(host: h, domain: d)
        case (.cidr(let x), .cidr(let y)): serverOK = x.covers(y)
        case (.host(let x), .host(let y)): serverOK = x == y
        default: serverOK = false
        }
        let transportOK = b.transport == .any || b.transport == n.transport
        let directionOK = b.direction == .both || b.direction == n.direction
        let interfaceOK = b.interface == .any || b.interface == n.interface
        let geoOK = b.geo == .any || b.geo == n.geo
        return appOK && (serverOK || b.server == n.server) && b.port.covers(n.port) && transportOK && directionOK && interfaceOK && geoOK
    }

    /// "More specific than ‘Allow Slack → any server’, so it decides first." etc.
    public static func explanation(for rule: Rule, in rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup] = [],
                                   profiles: [Profile] = [], blocked: BlocklistIndex = BlocklistIndex(lists: []),
                                   appInstalled: (AppRef) -> Bool = defaultAppInstalled) -> String {
        var parts: [String] = []
        if !rule.isEnabled { return "This rule is turned off, so connections fall through to the next rule or your mode." }
        let group = groups.first { $0.id == rule.groupID }
        if let group, !group.isEnabled { return "This rule’s group “\(group.name)” is turned off, so the rule does not apply." }
        if case .app(let ref) = rule.condition.app, !appInstalled(ref) {
            return "The app with this code signature is no longer installed, so this rule can’t match anything."
        }
        let others = rules.filter { $0.id != rule.id && $0.isEnabled && !$0.lifetime.isExpired(at: Date()) }
        if rule.isPriority {
            let overridden = others.filter { !$0.isPriority && $0.action != rule.action && overlaps($0, rule) }.count
            parts.append(overridden == 0
                ? "Priority rule: it decides before every rule that is not a priority rule, and before blocklists."
                : "Priority rule: it decides before every rule that is not a priority rule, and before blocklists. It overrides \(overridden) \(overridden == 1 ? "rule" : "rules") with a different action.")
        } else if let priority = others.first(where: { $0.isPriority && $0.action != rule.action && overlaps($0, rule) }) {
            parts.append("The priority rule “\(priority.title(appGroups: appGroups))” decides first where both match.")
        }
        if let broader = others.first(where: { covers($0, rule) && $0.condition.specificity < rule.condition.specificity }) {
            parts.append("More specific than “\(broader.title(appGroups: appGroups))”, so it decides first.")
        }
        let redundancy = Redundancy(rules: rules, groups: groups, profiles: profiles, blocked: blocked, now: Date(), unavailable: [])
        if let id = redundancy.cover(for: rule), let redundant = rules.first(where: { $0.id == id }) {
            parts.append("Every connection this rule matches is already decided the same way by “\(redundant.title(appGroups: appGroups))”.")
        }
        let spec = rule.condition.specificity
        if let conflict = others.first(where: { $0.isPriority == rule.isPriority && $0.action != rule.action && $0.condition.specificity == spec && overlaps($0, rule) }) {
            parts.append(rule.action == .deny
                ? "Conflicts with “\(conflict.title(appGroups: appGroups))”. This rule wins because deny wins a tie."
                : "Conflicts with “\(conflict.title(appGroups: appGroups))”, which wins because deny wins a tie.")
        }
        if parts.isEmpty { parts.append(spec.serverRank == 0 && spec.portRank == 0 ? "Applies when no more specific rule matches." : "No other rule decides the same connections.") }
        return parts.joined(separator: " ")
    }

    private static func overlaps(_ a: Rule, _ b: Rule) -> Bool { covers(a, b) || covers(b, a) || a.condition == b.condition
        || (a.condition.app == b.condition.app && a.condition.server == b.condition.server) }
}
