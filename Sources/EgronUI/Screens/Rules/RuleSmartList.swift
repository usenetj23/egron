import SwiftUI
import EgronCore

/// Smart lists under the Rules entry in the sidebar. They are views on the
/// same rule set — the engine, the store and the rule contents stay untouched, only the Rules
/// screen's visible scope changes. Only "Active" and "Recently Used" read live traffic; the rest are
/// pure functions of stored rule fields.
enum RuleSmartList: String, Hashable, CaseIterable, Identifiable {
    case active
    case denied
    case recentChanges
    case recentlyUsed
    case temporary
    case unapproved

    var id: String { rawValue }

    /// Window for "Recent Changes". A display choice, not a rule — nothing about the
    /// stored rules depends on it.
    static let recentWindow: TimeInterval = 7 * 24 * 60 * 60

    /// Window for "Recently Used" — rules used in the last 30 minutes. Live
    /// monitor flows count through `RuleTraffic.lastSeen`, so a rule still in use shows up
    /// even before its persisted `lastMatchedAt` reaches the disk.
    static let usedWindow: TimeInterval = 30 * 60

    var title: String {
        switch self {
        case .active: "Active"
        case .denied: "Denied"
        case .recentChanges: "Recent Changes"
        case .recentlyUsed: "Recently Used"
        case .temporary: "Temporary"
        case .unapproved: "Unapproved"
        }
    }

    var symbolName: String {
        switch self {
        // The same marks the rule list draws for Allow and Deny.
        case .active: RuleAction.allow.symbolName
        case .denied: RuleAction.deny.symbolName
        case .recentChanges: "clock"
        case .recentlyUsed: "clock.arrow.circlepath"
        case .temporary: "hourglass"
        case .unapproved: "questionmark.square.dashed"
        }
    }

    /// Colour coding: green for live matches and rules with a lifetime, red for denials,
    /// orange for the time lists, blue for the review queue.
    var tint: Color {
        switch self {
        case .active: RuleAction.allow.tint
        case .unapproved: Theme.incoming
        case .denied: RuleAction.deny.tint
        case .recentChanges, .recentlyUsed: Theme.outgoing
        case .temporary: Theme.allowed
        }
    }

    var help: String {
        switch self {
        case .active: "Rules a live connection matched right now."
        case .denied: "Rules whose action is Deny."
        case .recentChanges: "Rules added or modified in the last seven days."
        case .recentlyUsed: "Rules that matched a connection in the last 30 minutes."
        case .temporary: "Rules with a lifetime: until quit, until restart, or until a date."
        case .unapproved: "Rules the app made on your behalf that you have not reviewed yet."
        }
    }

    /// Does this row belong to the list? `now` is injected so tests can pin the clock;
    /// `changes` picks the Added/Modified half of "Recent Changes".
    func matches(_ row: RuleRow, now: Date = Date(), changes: RecentChangesMode = .added) -> Bool {
        switch self {
        case .active:
            return row.traffic?.isActive == true
        case .denied:
            return row.rule.action == .deny
        case .recentChanges:
            let cutoff = now.addingTimeInterval(-Self.recentWindow)
            switch changes {
            case .added:
                return row.rule.createdAt >= cutoff
            case .modified:
                // A change includes creation: a rule never edited still counts from when
                // it arrived.
                return (row.rule.modifiedAt ?? row.rule.createdAt) >= cutoff
            }
        case .recentlyUsed:
            let cutoff = now.addingTimeInterval(-Self.usedWindow)
            if let traffic = row.traffic, traffic.lastSeen >= cutoff { return true }
            guard let last = row.rule.lastMatchedAt else { return false }
            return last >= cutoff
        case .temporary:
            return row.rule.lifetime != .forever
        case .unapproved:
            return row.rule.isUnapproved
        }
    }
}

/// The two halves of the "Recent Changes" list: the Added/Modified toggle.
enum RecentChangesMode: String, CaseIterable, Identifiable {
    case added
    case modified

    var id: String { rawValue }

    var title: String {
        switch self {
        case .added: "Added"
        case .modified: "Modified"
        }
    }
}
