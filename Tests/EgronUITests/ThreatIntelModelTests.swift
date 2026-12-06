import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("Threat intel across launches") struct ThreatIntelModelTests {
    @Test func aCachedAnswerFromTodayIsNotAskedForAgain() async throws {
        let store = try Store(location: .memory)
        let now = Date(timeIntervalSince1970: 20_000 * 86_400 + 3_600)
        var cache = ThreatIntelCache()
        cache.spend(.abuseipdb, apiKey: "k", now: now)
        cache.record(ThreatIntelVerdict(ip: "8.8.8.8", provider: .abuseipdb, status: .clean, score: 0, detail: "", checkedAt: now),
                     apiKey: "k", now: now)
        try await store.setSetting(StoreKey.threatIntelCache, String(decoding: JSONEncoder().encode(cache), as: UTF8.self))
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem(); m.clock = { now }
        await m.start()
        m.updateSettings(by: .user) { $0.threatIntelProvider = .abuseipdb; $0.threatIntelAPIKey = "k" }
        #expect(m.threatVerdict(forIP: "8.8.8.8")?.status == .clean)
        m.refreshThreatVerdict(forIP: "8.8.8.8")
        #expect(m.threatIntelChecks.isEmpty && m.abuseIPDBChecksToday == 1)
        await m.stop()
    }

    private func model(at now: Date, cache: ThreatIntelCache = ThreatIntelCache()) async throws -> AppModel {
        let store = try Store(location: .memory)
        try await store.setSetting(StoreKey.threatIntelCache, String(decoding: JSONEncoder().encode(cache), as: UTF8.self))
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem(); m.clock = { now }
        await m.start()
        m.updateSettings(by: .user) {
            $0.threatIntelProvider = .abuseipdb; $0.threatIntelAPIKey = "main"; $0.abuseIPDBDailyLimit = 2
            $0.threatIntelBackups = [ThreatIntelAccount(provider: .otx, apiKey: "backup")]
        }
        return m
    }

    @Test func theMainProviderIsUsedWhileItHasQuota() async throws {
        let now = Date(timeIntervalSince1970: 20_000 * 86_400 + 3_600)
        let m = try await model(at: now)
        #expect(m.activeThreatAccount()?.provider == .abuseipdb)
        await m.stop()
    }

    @Test func aSpentQuotaPassesChecksToTheNextProvider() async throws {
        let now = Date(timeIntervalSince1970: 20_000 * 86_400 + 3_600)
        var cache = ThreatIntelCache()
        cache.spend(.abuseipdb, apiKey: "main", now: now)
        cache.spend(.abuseipdb, apiKey: "main", now: now)
        let m = try await model(at: now, cache: cache)
        #expect(m.activeThreatAccount()?.provider == .otx, "AbuseIPDB used its 2 checks")
        await m.stop()
    }

    @Test func noProviderCanTakeACheckWhenAllAreSpent() async throws {
        let now = Date(timeIntervalSince1970: 20_000 * 86_400 + 3_600)
        var cache = ThreatIntelCache()
        cache.spend(.abuseipdb, apiKey: "main", now: now)
        cache.spend(.abuseipdb, apiKey: "main", now: now)
        cache.record(ThreatIntelVerdict(ip: "1.1.1.1", provider: .otx, status: .error, score: 0, detail: "", checkedAt: now,
                                        failure: .rateLimited), apiKey: "backup", now: now)
        let m = try await model(at: now, cache: cache)
        #expect(m.activeThreatAccount() == nil)
        #expect(!m.canSendThreatIntelCheck(now: now))
        await m.stop()
    }

    @Test func aBackupWithoutAKeyOrOfTheSameProviderIsNotAnAccount() {
        var settings = AppSettings()
        settings.threatIntelProvider = .abuseipdb
        settings.threatIntelAPIKey = "main"
        settings.threatIntelBackups = [ThreatIntelAccount(provider: .otx), ThreatIntelAccount(provider: .abuseipdb, apiKey: "again"),
                                       ThreatIntelAccount(provider: .virustotal, apiKey: "vt")]
        #expect(settings.threatIntelAccounts.map(\.provider) == [.abuseipdb, .virustotal])
    }

    @Test func settingsSavedBeforeBackupsStillLoad() throws {
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(AppSettings())) as? [String: Any])
        json.removeValue(forKey: "threatIntelBackups")
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(back.threatIntelBackups.isEmpty)
    }
}

@MainActor
@Suite("Monitor country filter") struct MonitorCountryFilterTests {
    @Test func aCountryFilterKeepsOnlyThoseCountries() {
        var filter = MonitorFilter()
        #expect(!filter.isActive)
        filter.countries = ["US"]
        #expect(filter.isActive)
        let us = T.flow(T.slack, host: "a.example", ip: "203.0.113.1")
        let pl = T.flow(T.slack, host: "b.example", ip: "203.0.113.2", cc: "PL", country: "Poland")
        #expect(filter.accepts(us) && !filter.accepts(pl))
        #expect(CountryFlagText.emoji("pl") == "🇵🇱")
    }
}
