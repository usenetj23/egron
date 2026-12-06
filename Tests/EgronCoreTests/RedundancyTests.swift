import Foundation
import Testing
@testable import EgronCore

/// "Redundant" is advice to delete, so deleting every rule it names must change no verdict.
@Suite("Redundant rules") struct RedundancyTests {
    private func redundant(_ rules: [Rule], groups: [RuleGroup] = [Fx.group], profiles: [Profile] = [], blocklists: [Blocklist] = []) -> [UUID: UUID] {
        let found = RuleAnalyzer.suggestions(rules: rules, groups: groups, profiles: profiles,
                                             blocked: BlocklistIndex(lists: blocklists),
                                             now: Fx.t0, appInstalled: { _ in true })
        return Dictionary(uniqueKeysWithValues: found.compactMap { s in s.coveredBy.map { (s.ruleID, $0) } })
    }

    private let broad = Fx.rule(.allow)
    private let narrow = Fx.rule(.allow, server: .host("api.example.com"))

    @Test func namesTheRuleThatCoversIt() {
        #expect(redundant([broad, narrow]) == [narrow.id: broad.id])
    }

    @Test func aRuleInAGroupThatIsOffCoversNothing() {
        let off = RuleGroup(name: "Off", isEnabled: false)
        let cover = Fx.rule(.allow, group: off)
        #expect(redundant([cover, narrow], groups: [Fx.group, off]).isEmpty)
    }

    @Test func aCoverMissingFromAProfileThatUsesTheRuleCoversNothing() {
        let other = RuleGroup(name: "Other")
        let cover = Fx.rule(.allow, group: other)
        let work = Profile(name: "Work", enabledGroupIDs: [Fx.group.id])
        #expect(redundant([cover, narrow], groups: [Fx.group, other], profiles: [work]).isEmpty)
    }

    @Test func aCoverThatEndsSoonerCoversNothing() {
        let temporary = Fx.rule(.allow, lifetime: .until(Fx.t0.addingTimeInterval(60)))
        #expect(redundant([temporary, narrow]).isEmpty)
    }

    @Test func anOppositeRuleBetweenThemKeepsTheNarrowOne() {
        let deny = Fx.rule(.deny, server: .domain("example.com"))
        #expect(redundant([broad, deny, narrow])[narrow.id] == nil)
    }

    @Test func aBlocklistThatWouldWinKeepsTheNarrowAllow() throws {
        let entry = try #require(BlocklistEntry("api.example.com"))
        let list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"), entries: [entry])
        #expect(redundant([broad, narrow], blocklists: [list]).isEmpty)
    }

    @Test func ofTwoIdenticalRulesOneIsKept() {
        let older = Fx.rule(.allow, server: .host("api.example.com"), created: Fx.t0.addingTimeInterval(-10))
        #expect(redundant([older, narrow]) == [older.id: narrow.id])
    }

    @Test func deletingEverythingSuggestedChangesNoVerdict() {
        let rules = [Fx.rule(.allow, server: .domain("example.com")), narrow,
                     Fx.rule(.allow, server: .domain("api.example.com")),
                     Fx.rule(.allow, server: .host("api.example.com"), port: .single(443))]
        let gone = Set(redundant(rules).keys)
        let kept = rules.filter { !gone.contains($0.id) }
        #expect(gone.count == 3)
        #expect(kept.first?.condition.server == .domain("example.com"))
    }

    @Test func aRuleForOneCountryDoesNotCoverEveryCountry() {
        var local = broad
        local.condition.geo = .countries(["PL"])
        #expect(!RuleAnalyzer.covers(local, narrow))
    }
}
