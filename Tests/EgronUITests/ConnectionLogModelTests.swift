import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Connection log in the app") struct ConnectionLogModelTests {
    private func connection(_ host: String) -> Connection {
        Connection(app: AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app",
                                     signing: CodeSigning(kind: .adHoc)),
                   endpoint: Endpoint(host: host, ip: "192.0.2.7", port: 443, transport: .tcp),
                   verdict: Verdict(action: .deny, source: .modeDefault(.silentDeny), reason: "Silent Deny"))
    }

    @Test func everyOpeningIsOneEntry() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.handle(.opened(connection("a.example")))
        m.handle(.opened(connection("a.example")))
        let entries = try await m.logEntries(LogQuery(), range: nil)
        #expect(entries.count == 2)
        #expect(entries.first?.appName == "Chat" && entries.first?.action == .deny && entries.first?.reason == "Silent Deny")
        #expect(m.connections.count <= 1)
    }

    @Test func clearingHistoryAlsoDropsEntriesNotYetWritten() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.handle(.opened(connection("a.example")))
        m.clearHistory()
        #expect(try await m.logEntries(LogQuery(), range: nil).isEmpty)
    }

    @Test func savedFiltersComeBack() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.saveLogFilter(named: "Blocked", LogQuery(action: .deny))
        m.saveLogFilter(named: "Blocked", LogQuery(action: .deny, text: "x"))
        await m.logFilterWrite?.value
        #expect(await m.savedLogFilters() == [SavedLogFilter(name: "Blocked", query: LogQuery(action: .deny, text: "x"))])
        m.deleteLogFilter(named: "Blocked")
        await m.logFilterWrite?.value
        #expect(await m.savedLogFilters().isEmpty)
    }
}
