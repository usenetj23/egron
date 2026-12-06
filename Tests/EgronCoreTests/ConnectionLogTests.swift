import Foundation
import Testing
@testable import EgronCore

@Suite("Connection log") struct ConnectionLogTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func entry(_ app: String, _ host: String, _ action: RuleAction = .allow, ago: TimeInterval = 0, port: UInt16 = 443) -> LogEntry {
        LogEntry(at: now.addingTimeInterval(-ago), appID: app.lowercased(), appName: app, action: action, host: host,
                 ip: "192.0.2.1", port: port, transport: .tcp, direction: .outgoing, interface: "en0", country: "PL", reason: "test")
    }

    private func store(_ entries: [LogEntry]) async throws -> Store {
        let store = try Store(location: .memory)
        try await store.append(log: entries)
        return store
    }

    @Test func newestFirstWithinTheRange() async throws {
        let s = try await store([entry("A", "old.example", ago: 7200), entry("B", "new.example", ago: 60)])
        let hour = try await s.logEntries(LogQuery(), since: now.addingTimeInterval(-3600))
        #expect(hour.map(\.host) == ["new.example"])
        let all = try await s.logEntries(LogQuery(), since: .distantPast)
        #expect(all.map(\.host) == ["new.example", "old.example"])
        #expect(all.allSatisfy { $0.id > 0 })
    }

    @Test func filtersByActionAndByText() async throws {
        let s = try await store([entry("Safari", "a.example"), entry("Chat", "b.example", .deny, port: 3000)])
        #expect(try await s.logEntries(LogQuery(action: .deny), since: .distantPast).map(\.appName) == ["Chat"])
        #expect(try await s.logEntries(LogQuery(text: "safa"), since: .distantPast).map(\.appName) == ["Safari"])
        #expect(try await s.logEntries(LogQuery(text: "3000"), since: .distantPast).map(\.appName) == ["Chat"])
        #expect(try await s.logEntries(LogQuery(text: "%"), since: .distantPast).isEmpty, "a typed % is not a wildcard")
    }

    @Test func pagesAndPrunes() async throws {
        let s = try await store((0..<5).map { entry("A", "h\($0).example", ago: Double(50 - $0)) })
        #expect(try await s.logEntries(LogQuery(), since: .distantPast, limit: 2, offset: 2).map(\.host) == ["h2.example", "h1.example"])
        try await s.pruneLog(before: now.addingTimeInterval(-47.5), keeping: 2)
        #expect(try await s.logEntries(LogQuery(), since: .distantPast).map(\.host) == ["h4.example", "h3.example"])
    }

    @Test func clearingHistoryEmptiesTheLog() async throws {
        let s = try await store([entry("A", "a.example")])
        try await s.clearHistory()
        #expect(try await s.logEntries(LogQuery(), since: .distantPast).isEmpty)
    }

    @Test func csvDoesNotLetARemoteNameRunAsAFormula() {
        let csv = LogEntry.csv([entry("A", "=cmd.example"), entry("B", "with,comma")])
        #expect(csv.hasPrefix("time,action,application,host,address,port,protocol,direction,interface,country,reason\r\n"))
        #expect(csv.contains("'=cmd.example"))
        #expect(csv.contains("\"with,comma\""))
    }
}
