import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor
@Suite("Country database updates") struct CountryDatabaseModelTests {
    nonisolated static let bundled = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Resources/GeoIP/dbip-country-lite.mmdb")

    /// A model whose downloads copy the bundled database instead of contacting DB-IP.
    private func model(folder: URL, asked: Recorder) throws -> AppModel {
        let library = GeoIPLibrary(userFolder: folder, bundledFiles: [Self.bundled], worldMap: .empty)
        let m = AppModel(store: try Store(location: .memory), geoIP: library)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        m.attachGeoLibrary(library)
        m.fetchCountryDatabase = { folder, month in
            asked.months.append(month)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let target = folder.appendingPathComponent(CityDatabase.Edition.country.fileName)
            try? FileManager.default.removeItem(at: target)
            try FileManager.default.copyItem(at: Self.bundled, to: target)
        }
        return m
    }

    final class Recorder: @unchecked Sendable { var months: [String?] = []; var shipped: [URL?] = [] }

    private func folder() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("egron-country-\(UUID().uuidString)", isDirectory: true)
    }

    @Test func anUpdateByHandInstallsAndHandsTheDatabaseOn() async throws {
        let dir = folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let asked = Recorder()
        let m = try model(folder: dir, asked: asked)
        m.onCountryDatabaseChanged = { asked.shipped.append($0) }
        #expect(asked.shipped.last??.standardizedFileURL == Self.bundled.standardizedFileURL)

        await m.updateCountryDatabase()
        #expect(asked.months == [nil])
        #expect(asked.shipped.last??.deletingLastPathComponent().standardizedFileURL == dir.standardizedFileURL)
        #expect(m.countryDatabaseError == nil)
    }

    @Test func theMonthlyUpdateRunsOnlyWhenTurnedOn() async throws {
        let dir = folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let asked = Recorder()
        let m = try model(folder: dir, asked: asked)
        await m.start()
        let later = Date().addingTimeInterval(400 * 86_400)

        await m.checkCountryDatabaseUpdate(now: later)?.value
        #expect(asked.months.isEmpty)

        m.updateSettings { $0.updateCountryDatabaseMonthly = true }
        await m.checkCountryDatabaseUpdate(now: later)?.value
        #expect(asked.months == [CityDatabase.month(of: later)])

        // Once a day at most, even when the release is not out yet.
        await m.checkCountryDatabaseUpdate(now: later.addingTimeInterval(3600))?.value
        #expect(asked.months.count == 1)
        await m.stop()
    }

    @Test func aFailedDownloadIsReported() async throws {
        let dir = folder(); defer { try? FileManager.default.removeItem(at: dir) }
        let m = try model(folder: dir, asked: Recorder())
        m.fetchCountryDatabase = { _, _ in throw CityDatabase.Failure.http(500) }
        await m.updateCountryDatabase()
        #expect(m.countryDatabaseError?.contains("500") == true)
    }
}
