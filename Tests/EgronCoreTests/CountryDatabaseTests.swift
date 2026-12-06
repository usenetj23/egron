import Foundation
import Testing
@testable import EgronCore

/// The country database the filter uses for location rules, checked against the bundled DB-IP Lite file.
@Suite("Country database") struct CountryDatabaseTests {
    @Test func answersCountryCodesFromAnInstalledDatabase() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = CountryDatabaseStore(directory: dir)
        #expect(store.buildDate == nil && store.countryCode(ip: "8.8.8.8") == nil)

        #expect(store.install(try Data(contentsOf: GeoIPTests.countryDB)))
        #expect(store.buildDate != nil)
        #expect(store.countryCode(ip: "8.8.8.8") == "US")
    }

    @Test func privateAndLocalAddressesHaveNoCountry() throws {
        let store = CountryDatabaseStore(contentsOf: GeoIPTests.countryDB)
        for ip in ["192.168.1.1", "10.0.0.1", "127.0.0.1", "fe80::1", "not an address"] {
            #expect(store.countryCode(ip: ip) == nil, "\(ip)")
        }
    }

    @Test func keepsTheInstalledDatabaseAcrossRestarts() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(CountryDatabaseStore(directory: dir).install(try Data(contentsOf: GeoIPTests.countryDB)))
        #expect(CountryDatabaseStore(directory: dir).countryCode(ip: "8.8.8.8") == "US")
    }

    @Test func rejectsDataThatIsNotACountryDatabaseAndKeepsTheOldOne() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = CountryDatabaseStore(directory: dir)
        #expect(store.install(try Data(contentsOf: GeoIPTests.countryDB)))
        #expect(!store.install(Data("nonsense".utf8)))
        #expect(!store.install(Data()))
        #expect(store.countryCode(ip: "8.8.8.8") == "US")
    }

    @Test func monthlyReleaseNamesFollowDBIP() {
        #expect(CityDatabase.url(month: "2026-12", edition: .country).absoluteString
                == "https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz")
        #expect(CityDatabase.Edition.country.fileName == "dbip-country-lite.mmdb")
        #expect(CityDatabase.url(month: "2026-12").lastPathComponent == "dbip-city-lite-2026-12.mmdb.gz")
    }

    @Test func libraryNamesTheNewestCountryDatabase() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let library = GeoIPLibrary(userFolder: dir, bundledFiles: [GeoIPTests.countryDB], worldMap: GeoIPTests.worldMap)
        #expect(library.countryDatabaseURL?.standardizedFileURL == GeoIPTests.countryDB.standardizedFileURL)
    }
}

extension CountryDatabaseTests {
    @Test func sendsTheDatabaseOnlyWhenTheFilterHoldsAnother() {
        let built = Date(timeIntervalSince1970: 1_790_000_000)
        #expect(CountryDatabaseStore.shouldSend(appBuild: built, filterEpoch: 0))
        #expect(CountryDatabaseStore.shouldSend(appBuild: built, filterEpoch: built.timeIntervalSince1970 - 86_400))
        #expect(!CountryDatabaseStore.shouldSend(appBuild: built, filterEpoch: built.timeIntervalSince1970))
        #expect(!CountryDatabaseStore.shouldSend(appBuild: nil, filterEpoch: 0))
    }
}
