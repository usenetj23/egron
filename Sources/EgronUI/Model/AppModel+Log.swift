import Foundation
import EgronCore

extension AppModel {
    /// The scene id of the Connection Log window.
    public static let logWindowID = "connection-log"

    /// Entries from the last `range` seconds (nil for all kept), newest first.
    func logEntries(_ query: LogQuery, range: TimeInterval?, limit: Int = 1000, offset: Int = 0) async throws -> [LogEntry] {
        flushDirtyState()
        await withCheckedContinuation { persist(.barrier($0)) }
        let since = range.map { Date().addingTimeInterval(-$0) } ?? .distantPast
        return try await store.logEntries(query, since: since, limit: limit, offset: offset)
    }

    func savedLogFilters() async -> [SavedLogFilter] {
        guard let text = try? await store.setting(StoreKey.logFilters), let data = text.data(using: .utf8) else { return [] }
        return (try? JSONDecoder().decode([SavedLogFilter].self, from: data)) ?? []
    }

    /// Saves `query` under `name`, replacing a filter of the same name.
    func saveLogFilter(named name: String, _ query: LogQuery) {
        changeLogFilters { $0.removeAll { $0.name == name }; $0.append(SavedLogFilter(name: name, query: query)) }
    }

    func deleteLogFilter(named name: String) {
        changeLogFilters { $0.removeAll { $0.name == name } }
    }

    /// Changes run one after another, each reading what the one before wrote.
    private func changeLogFilters(_ change: @escaping @MainActor (inout [SavedLogFilter]) -> Void) {
        let previous = logFilterWrite
        logFilterWrite = Task { [weak self] in
            await previous?.value
            guard let self else { return }
            var filters = await savedLogFilters()
            change(&filters)
            filters.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            guard let data = try? JSONEncoder().encode(filters) else { return }
            persist(.setting(StoreKey.logFilters, String(decoding: data, as: UTF8.self)))
            await withCheckedContinuation { persist(.barrier($0)) }
            logRevision &+= 1
        }
    }
}
