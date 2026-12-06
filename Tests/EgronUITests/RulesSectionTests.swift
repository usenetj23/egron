import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

/// The per-application section grouping of the rules list: one collapsed header per app, rules only
/// visible under their own header, and stable row identity for the synthesized header rows.
@MainActor
@Suite("Rules application sections") struct RulesSectionTests {

    private func row(_ app: AppMatcher, name: String = "rule", groupID: UUID = UUID()) -> RuleRow {
        let rule = Rule(id: UUID(), name: name, notes: "", action: .allow,
                        condition: RuleCondition(app: app), isEnabled: true, createdAt: Date(),
                        lastMatchedAt: nil, matchCount: 0, groupID: groupID)
        return RuleRow(rule: rule, groupName: "g", groupColor: .blue, groupIsEnabled: true,
                       appName: name, serverText: "", portText: "", lifetimeText: "", suggestion: nil)
    }

    private func appRef(_ bundleID: String) -> AppRef {
        AppRef(name: bundleID, bundleID: bundleID, identifyBy: .signature)
    }

    private func header(_ row: RuleRow) -> RuleSection? { row.section }

    @Test func collapsedSectionsShowOnlyHeadersInOrderOfFirstAppearance() {
        let rows = [row(.app(appRef("com.a")), name: "a1"),
                    row(.app(appRef("com.b")), name: "b1"),
                    row(.app(appRef("com.a")), name: "a2")]
        let grouped = RuleRow.grouped(byApplication: rows, expandedKeys: [], forceExpanded: false)
        #expect(grouped.count == 2)
        #expect(grouped.allSatisfy { $0.isSection })
        #expect(header(grouped[0])?.title == "a1")
        #expect(header(grouped[0])?.count == 2)
        #expect(header(grouped[1])?.title == "b1")
        #expect(header(grouped[1])?.count == 1)
    }

    @Test func expandedSectionShowsItsRulesRightBelowItsHeader() {
        let rows = [row(.app(appRef("com.a")), name: "a1"),
                    row(.app(appRef("com.b")), name: "b1"),
                    row(.app(appRef("com.a")), name: "a2")]
        let keyA = RuleSection.key(for: .app(appRef("com.a")))
        let grouped = RuleRow.grouped(byApplication: rows, expandedKeys: [keyA], forceExpanded: false)
        #expect(grouped.count == 4)
        #expect(header(grouped[0])?.key == keyA)
        #expect(grouped[1].rule.name == "a1")
        #expect(grouped[2].rule.name == "a2")
        #expect(header(grouped[3])?.title == "b1")
    }

    @Test func forceExpandedShowsEveryRuleUnderItsHeader() {
        let rows = [row(.app(appRef("com.a")), name: "a1"),
                    row(.app(appRef("com.b")), name: "b1")]
        let grouped = RuleRow.grouped(byApplication: rows, expandedKeys: [], forceExpanded: true)
        #expect(grouped.count == 4)
        #expect(!grouped.contains { $0.isBlocklist })
    }

    @Test func blocklistPseudoRowsStayOnTopAndAreNeverGrouped() {
        let blocklist = Blocklist(id: UUID(), name: "test list", source: .imported(path: "/tmp/x"))
        let pseudo = RuleRow(rule: Rule(id: UUID(), name: "list", notes: "", action: .deny,
                                        condition: RuleCondition(), isEnabled: true, createdAt: Date(),
                                        groupID: UUID()),
                             groupName: "", groupColor: .gray, groupIsEnabled: true,
                             appName: "test list", serverText: "", portText: "", lifetimeText: "",
                             suggestion: nil, blocklist: blocklist)
        let rows = [row(.app(appRef("com.a")), name: "a1"), pseudo, row(.app(appRef("com.a")), name: "a2")]
        let grouped = RuleRow.grouped(byApplication: rows, expandedKeys: [], forceExpanded: false)
        #expect(grouped.first?.isBlocklist == true)
        #expect(grouped.count == 2) // the pseudo-row stays on top; com.a collapses into one header
        #expect(header(grouped[1])?.count == 2)
    }

    @Test func sameAppAcrossDifferentRuleGroupsIsOneSection() {
        let group1 = UUID()
        let group2 = UUID()
        let rows = [row(.app(appRef("com.shared")), name: "s1", groupID: group1),
                    row(.app(appRef("com.shared")), name: "s2", groupID: group2)]
        let grouped = RuleRow.grouped(byApplication: rows, expandedKeys: [], forceExpanded: false)
        #expect(grouped.count == 1)
        #expect(header(grouped.first ?? row(.any))?.count == 2)
    }

    @Test func sectionKeysFollowBundleIDThenPathThenName() {
        #expect(RuleSection.key(for: .any) == "any")
        #expect(RuleSection.key(for: .appleServices) == "apple-services")
        let groupID = UUID()
        #expect(RuleSection.key(for: .group(groupID)) == "group:\(groupID.uuidString)")
        #expect(RuleSection.key(for: .app(AppRef(name: "X", bundleID: "com.x", path: "/X", identifyBy: .signature))) == "app:com.x")
        #expect(RuleSection.key(for: .app(AppRef(name: "tool", path: "/usr/local/bin/tool", identifyBy: .path))) == "path:/usr/local/bin/tool")
        #expect(RuleSection.key(for: .app(AppRef(name: "mystery"))) == "name:mystery")
    }

    @Test func headerRowsCarryStableDistinctIdentities() {
        let key1 = "app:com.one"
        let key2 = "app:com.two"
        let id1 = RuleRow.stableUUID(key1)
        #expect(id1 == RuleRow.stableUUID(key1))
        #expect(id1 != RuleRow.stableUUID(key2))
        let section = RuleSection(key: key1, title: "One", count: 1, isExpanded: false,
                                  matcher: .app(appRef("com.one")), standInID: id1)
        let headerRow = RuleRow.headerRow(for: section)
        #expect(headerRow.id == id1)
        #expect(headerRow.isSection)
        #expect(!headerRow.isBlocklist)
    }

    @Test func displayNameFallsBackToTheStoredNameForUnknownApps() {
        // Nothing is installed under this identifier; the stored name (the rule file import's
        // bundle id) is the last resort and must come back unchanged.
        let ref = AppRef(name: "com.egron.definitely-not-installed-xyz",
                         bundleID: "com.egron.definitely-not-installed-xyz", identifyBy: .signature)
        #expect(AppDisplayName.resolve(ref) == "com.egron.definitely-not-installed-xyz")
    }

    @Test func displayNameResolvesTheBundleOnDisk() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("egron-display-name-\(UUID().uuidString)", isDirectory: true)
        let appURL = dir.appendingPathComponent("TempApp.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appURL.appendingPathComponent("Contents/MacOS", isDirectory: true),
                                                withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let plist: [String: Any] = ["CFBundleName": "TempAppName", "CFBundleIdentifier": "io.egron.test.tempapp"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: appURL.appendingPathComponent("Contents/Info.plist"))
        try Data().write(to: appURL.appendingPathComponent("Contents/MacOS/TempApp"))

        // Rule files store paths without a leading slash; the resolver must cope.
        let relative = String(appURL.appendingPathComponent("Contents/MacOS/TempApp").path.dropFirst())
        let ref = AppRef(name: "TempApp", path: relative, identifyBy: .path)
        #expect(AppDisplayName.resolve(ref) == "TempAppName")
    }
}

/// The monitor's application focus (the binoculars jump from the rules list).
@MainActor
@Suite("Monitor application focus") struct MonitorFocusTests {

    @Test func focusMatchesTheSameAppByIdentity() {
        let app = AppIdentity(name: "Example", bundleID: "com.example.app",
                              path: "/Applications/Example.app/Contents/MacOS/Example",
                              signing: .developer("Example", team: "T123"))
        #expect(MonitorViewModel.matchesFocus(AppRef(name: "com.example.app", bundleID: "com.example.app",
                                                      identifyBy: .signature), app))
    }

    @Test func focusMatchesByPathWhenThereIsNoBundleID() {
        let app = AppIdentity(name: "tool", path: "/usr/local/bin/tool", signing: .adHoc)
        #expect(MonitorViewModel.matchesFocus(AppRef(name: "tool", path: "/usr/local/bin/tool",
                                                      identifyBy: .path), app))
        #expect(!MonitorViewModel.matchesFocus(AppRef(name: "other", path: "/usr/local/bin/other",
                                                       identifyBy: .path), app))
    }

    @Test func focusFallsBackToTheName() {
        let app = AppIdentity(name: "mystery", path: "/tmp/mystery", signing: .adHoc)
        #expect(MonitorViewModel.matchesFocus(AppRef(name: "mystery"), app))
        #expect(!MonitorViewModel.matchesFocus(AppRef(name: "other"), app))
    }
}