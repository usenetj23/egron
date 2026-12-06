import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

/// Rule file imports through `AppModel` keep lists from different files apart and validate every rule; subscribed
/// lists follow the automatic-update setting; feed API keys live in the credential store, not in the database.
@MainActor
@Suite("Rule file import model hardening") struct RuleFileImportModelHardeningTests {
    private func model(_ store: Store? = nil, credentials: (any FeedCredentialStore)? = nil) async throws -> AppModel {
        let m = AppModel(store: try store ?? Store(location: .memory))
        if let credentials { m.feedCredentials = credentials }
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()
        return m
    }

    // MARK: - Rule file import

    @Test func listsFromDifferentFilesStayApart() async throws {
        let m = try await model()
        let a = #"{"name":"File A","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["a-only.example"]}}]}"#
        let b = #"{"name":"File B","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["b-only.example"]}}]}"#
        try m.importRuleFile(from: Data(a.utf8))
        let second = try m.importRuleFile(from: Data(b.utf8))
        #expect(second.addedBlocklists == 1 && second.updatedBlocklists == 0)
        let values = m.blocklists.flatMap(\.entries).map(\.value)
        #expect(values.contains("a-only.example"))
        #expect(values.contains("b-only.example"))
    }

    @Test func reimportingTheSameFileUpdatesItsList() async throws {
        let m = try await model()
        let first = #"{"name":"File A","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["one.example"]}}]}"#
        let second = #"{"name":"File A","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["two.example"]}}]}"#
        try m.importRuleFile(from: Data(first.utf8))
        let summary = try m.importRuleFile(from: Data(second.utf8))
        #expect(summary.updatedBlocklists == 1 && summary.addedBlocklists == 0)
        let lists = m.blocklists.filter { $0.name == "File A (list 1)" }
        #expect(lists.count == 1)
        #expect(lists.first?.entries.map(\.value) == ["two.example"])
    }

    @Test func importRejectsRulesTheValidatorRejects() async throws {
        let m = try await model()
        var bad = Rule(action: .deny, condition: RuleCondition(server: .host("a.example"), port: .range(90, 80)),
                       groupID: UUID())
        bad.name = "reversed"
        let good = Rule(action: .deny, condition: RuleCondition(server: .host("b.example"), port: .single(22)), groupID: UUID())
        let result = RuleFileImport.Result(group: RuleGroup(name: "Checked"), rules: [bad, good], blocklists: [],
                                           warnings: [], skippedRules: 0)
        let summary = try m.importRuleFile(result)
        #expect(summary.addedRules == 1)
        #expect(summary.skippedRules == 1)
        #expect(summary.warnings.contains { $0.contains("reversed") })
        #expect(m.rules.allSatisfy { RuleValidator.validate($0).isEmpty })
    }

    // MARK: - Automatic list updates

    private func waitUntil(_ condition: () -> Bool) async {
        for _ in 0..<200 where !condition() { try? await Task.sleep(for: .milliseconds(50)) }
    }

    @Test func dueListsAreLeftAloneWhileAutomaticUpdatesAreOff() async throws {
        let m = try await model()
        // Nothing listens on port 1, so a download attempt fails at once and records `checkedAt`.
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://127.0.0.1:1/list.txt")!))
        m.blocklists.append(list)

        m.settings.autoUpdateBlocklists = false
        m.refreshDueBlocklists(now: Date())
        await Task.yield()
        #expect(m.refreshingBlocklistIDs.isEmpty)
        #expect(m.blocklists.first { $0.id == list.id }?.checkedAt == nil)

        m.settings.autoUpdateBlocklists = true
        m.refreshDueBlocklists(now: Date())
        await waitUntil { m.blocklists.first { $0.id == list.id }?.checkedAt != nil }
        #expect(m.blocklists.first { $0.id == list.id }?.checkedAt != nil)
    }

    // MARK: - Feed credentials

    @Test func feedKeyMovesToTheCredentialStoreAndLeavesTheDatabase() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(dir.appendingPathComponent("egron.sqlite")))
        let credentials = InMemoryFeedCredentialStore()

        // A list as an earlier build loaded it: the key came out of the list's own JSON.
        let first = try await model(store, credentials: credentials)
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!),
                             entries: [BlocklistEntry("a.example")!], feedAuth: FeedAuth(username: "user", apiKey: "legacy-key"))
        first.blocklists.append(list)
        first.restoreFeedCredentials()
        #expect(credentials.apiKey(for: list.id) == "legacy-key")
        await first.flushPersistence()
        await first.stop()

        // The same credential store fills the key back in on the next launch.
        let second = try await model(store, credentials: credentials)
        #expect(second.blocklists.first { $0.id == list.id }?.feedAuth == FeedAuth(username: "user", apiKey: "legacy-key"))
        await second.stop()

        // Without it, the database alone holds no key.
        let third = try await model(store, credentials: InMemoryFeedCredentialStore())
        #expect(third.blocklists.first { $0.id == list.id }?.feedAuth == FeedAuth(username: "user", apiKey: ""))
        await third.stop()
    }

    @Test func removingAListRemovesItsKey() async throws {
        let credentials = InMemoryFeedCredentialStore()
        let m = try await model(credentials: credentials)
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!),
                             feedAuth: FeedAuth(username: "", apiKey: "k"))
        m.blocklists.append(list)
        m.storeFeedCredential(list.feedAuth, for: list.id)
        #expect(credentials.apiKey(for: list.id) == "k")
        m.removeBlocklist(list.id)
        #expect(credentials.apiKey(for: list.id) == nil)
    }
}
