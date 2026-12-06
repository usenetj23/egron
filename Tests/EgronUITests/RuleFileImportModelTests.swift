import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

/// End-to-end shape of a rule file import through `AppModel`: where rules land, how blocklists
/// are attached, and that re-importing refreshes instead of duplicating.
@MainActor
@Suite("Rule file model import") struct RuleFileImportModelTests {

    static let fixture = #"""
    {"name":"import test","rules":[
      {"action":"allow","process":"identifier.APPLE/com.apple.icloud","remote-domains":["icloud.com"],"ports":"443"},
      {"action":"deny","remote":"list","remote-list":{"hostNames":["ads.example"],"domainNames":["spam.example"]}}
    ]}
    """#.data(using: .utf8)!

    @Test func importPlacesRulesInOneGroupAndAttachesBlocklists() async throws {
        let store = try Store(location: .memory)
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()

        let result = try RuleFileImport.parse(Self.fixture)
        let summary = try m.importRuleFile(result)
        #expect(summary.addedRules == 1)
        #expect(summary.addedBlocklists == 1)
        #expect(summary.updatedBlocklists == 0)

        let group = try #require(m.groups.first { $0.name == "import test" })
        #expect(m.rules.filter { $0.groupID == group.id }.count == 1)
        let list = try #require(m.blocklists.first { $0.name == "import test (list 2)" })
        #expect(list.entries.count == 2)
        #expect(list.entries.contains { $0.kind == .host && $0.value == "ads.example" })
        #expect(list.entries.contains { $0.kind == .domain && $0.value == "*.spam.example" })
        // Both the group and the blocklist must be enabled in the active profile, or the UI shows
        // an empty rules screen — the exact symptom this import is meant to fix.
        let profile = try #require(m.activeProfile)
        #expect(profile.enabledGroupIDs.contains(group.id))
        #expect(profile.enabledBlocklistIDs.contains(list.id))
        await m.stop()
    }

    @Test func reimportRefreshesListsWithoutDuplicatingRules() async throws {
        let store = try Store(location: .memory)
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()

        _ = try m.importRuleFile(try RuleFileImport.parse(Self.fixture))
        let firstRules = m.rules.count
        let firstLists = m.blocklists.count

        let summary = try m.importRuleFile(try RuleFileImport.parse(Self.fixture))
        #expect(summary.addedRules == 0)
        #expect(summary.skippedRules == 1) // the icloud rule already exists
        #expect(m.rules.count == firstRules)
        #expect(m.blocklists.count == firstLists)
        #expect(m.groups.filter { $0.name == "import test" }.count == 1) // group reused by name
        await m.stop()
    }

    @Test func priorityAndDisabledTwinsSurviveDedupAndReimportStaysIdempotent() async throws {
        // Same action + condition with a different priority/disabled flag is a distinct Little
        // Snitch construct — dedup must not drop either twin, and a second import must still be
        // a no-op for rules.
        let data = #"{"name":"twins","rules":[{"action":"deny","process":"/Applications/Twin.app","remote":"any"},{"action":"deny","priority":"override","process":"/Applications/Twin.app","remote":"any"},{"action":"allow","disabled":true,"process":"/Applications/Twin.app","remote-domains":"twin.example"}]}"#.data(using: .utf8)!
        let store = try Store(location: .memory)
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()

        let result = try RuleFileImport.parse(data)
        let summary = try m.importRuleFile(result)
        #expect(summary.addedRules == 3)

        let again = try m.importRuleFile(result)
        #expect(again.addedRules == 0)
        #expect(again.skippedRules == 3)
        await m.stop()
    }

    @Test func importSurvivesReloadAndWritesListFilesBesideTheDatabase() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("egron-rulefile-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(dir.appendingPathComponent("egron.sqlite")))
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()

        _ = try m.importRuleFile(try RuleFileImport.parse(Self.fixture))
        await m.flushPersistence()
        await m.stop()

        // The distilled list file must exist next to the database so the imported-list flow can
        // re-read it (and so the user can inspect what was distilled).
        let listFile = dir.appendingPathComponent("imports/import-test-list-2.txt")
        #expect(FileManager.default.fileExists(atPath: listFile.path))
        let contents = try String(contentsOf: listFile, encoding: .utf8)
        #expect(contents.contains("ads.example"))
        #expect(contents.contains("*.spam.example"))

        let again = AppModel(store: store)
        again.watchesNetwork = false; again.loginItem = NoLoginItem()
        await again.start()
        #expect(again.groups.contains { $0.name == "import test" })
        #expect(again.rules.contains { $0.condition.server == .domain("icloud.com") })
        #expect(again.blocklists.contains { $0.name == "import test (list 2)" && $0.entries.count == 2 })
        await again.stop()
    }
}
@MainActor
@Suite("Imported list file names") struct ImportedListFileNameTests {
    @Test func namesBecomeSlugsWithATextExtension() {
        #expect(AppModel.safeListFileName("Imported list 3") == "imported-list-3.txt")
        #expect(AppModel.safeListFileName("../../etc/passwd") == "etc-passwd.txt")
    }

    @Test func anEmptyNameStillGetsATextFile() {
        #expect(AppModel.safeListFileName("") == "imported-list.txt")
        #expect(AppModel.safeListFileName("***") == "imported-list.txt")
    }
}
