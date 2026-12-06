import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

/// The sidebar's smart lists: each list is a view over the same rules, so
/// what matters is exactly which rows it keeps and which it drops.
@MainActor
@Suite("Rule smart lists") struct RuleSmartListTests {

    private func row(action: RuleAction = .allow,
                     lifetime: RuleLifetime = .forever,
                     isUnapproved: Bool = false,
                     createdAt: Date = Date(),
                     modifiedAt: Date? = nil,
                     lastMatchedAt: Date? = nil,
                     traffic: RuleTraffic? = nil) -> RuleRow {
        let rule = Rule(id: UUID(), name: "r", notes: "", action: action, condition: RuleCondition(),
                        isEnabled: true, createdAt: createdAt, modifiedAt: modifiedAt,
                        lastMatchedAt: lastMatchedAt,
                        matchCount: 0, lifetime: lifetime, groupID: UUID(), isUnapproved: isUnapproved)
        return RuleRow(rule: rule, groupName: "g", groupColor: .blue, groupIsEnabled: true,
                       appName: "r", serverText: "", portText: "", lifetimeText: "", suggestion: nil,
                       traffic: traffic)
    }

    @Test func deniedKeepsOnlyDenyRules() {
        let now = Date()
        #expect(RuleSmartList.denied.matches(row(action: .deny), now: now))
        #expect(!RuleSmartList.denied.matches(row(action: .allow), now: now))
        #expect(!RuleSmartList.denied.matches(row(action: .ask), now: now))
    }

    @Test func temporaryKeepsRulesWithALifetime() {
        let now = Date()
        #expect(!RuleSmartList.temporary.matches(row(lifetime: .forever), now: now))
        #expect(RuleSmartList.temporary.matches(row(lifetime: .untilQuit), now: now))
        #expect(RuleSmartList.temporary.matches(row(lifetime: .untilRestart), now: now))
        #expect(RuleSmartList.temporary.matches(row(lifetime: .until(now.addingTimeInterval(60))), now: now))
    }

    @Test func unapprovedKeepsOnlyTheReviewQueue() {
        let now = Date()
        #expect(RuleSmartList.unapproved.matches(row(isUnapproved: true), now: now))
        #expect(!RuleSmartList.unapproved.matches(row(isUnapproved: false), now: now))
    }

    @Test func activeNeedsALiveFlow() {
        let now = Date()
        #expect(RuleSmartList.active.matches(row(traffic: RuleTraffic(flows: 1)), now: now))
        #expect(!RuleSmartList.active.matches(row(traffic: RuleTraffic(flows: 0)), now: now))
        #expect(!RuleSmartList.active.matches(row(traffic: nil), now: now))
    }

    @Test func recentChangesAddedUsesTheSevenDayWindow() {
        let now = Date()
        let old = now.addingTimeInterval(-RuleSmartList.recentWindow - 60)
        let fresh = now.addingTimeInterval(-RuleSmartList.recentWindow + 60)
        #expect(RuleSmartList.recentChanges.matches(row(createdAt: fresh), now: now))
        #expect(!RuleSmartList.recentChanges.matches(row(createdAt: old), now: now))
    }

    @Test func recentChangesModifiedFallsBackToCreation() {
        let now = Date()
        let createdFreshly = now.addingTimeInterval(-60)
        let createdLongAgo = now.addingTimeInterval(-RuleSmartList.recentWindow - 60)
        // Never edited: creation decides.
        #expect(RuleSmartList.recentChanges.matches(row(createdAt: createdFreshly), now: now, changes: .modified))
        #expect(!RuleSmartList.recentChanges.matches(row(createdAt: createdLongAgo), now: now, changes: .modified))
        // Edited long after creation still counts as a change.
        let edited = now.addingTimeInterval(-60)
        #expect(RuleSmartList.recentChanges.matches(row(createdAt: createdLongAgo, modifiedAt: edited), now: now, changes: .modified))
        // The Added half ignores the edit stamp.
        #expect(!RuleSmartList.recentChanges.matches(row(createdAt: createdLongAgo, modifiedAt: edited), now: now, changes: .added))
    }

    @Test func recentlyUsedIsTheThirtyMinuteWindow() {
        let now = Date()
        let fresh = now.addingTimeInterval(-(RuleSmartList.usedWindow - 60))
        let old = now.addingTimeInterval(-(RuleSmartList.usedWindow + 60))
        #expect(RuleSmartList.recentlyUsed.matches(row(lastMatchedAt: fresh), now: now))
        #expect(!RuleSmartList.recentlyUsed.matches(row(lastMatchedAt: old), now: now))
        #expect(!RuleSmartList.recentlyUsed.matches(row(lastMatchedAt: nil), now: now))
    }

    @Test func recentlyUsedCountsLiveTraffic() {
        let now = Date()
        let live = RuleTraffic(flows: 2, lastSeen: now.addingTimeInterval(-60))
        let stale = RuleTraffic(flows: 0, lastSeen: now.addingTimeInterval(-3600))
        #expect(RuleSmartList.recentlyUsed.matches(row(traffic: live), now: now))
        #expect(!RuleSmartList.recentlyUsed.matches(row(traffic: stale), now: now))
    }
}