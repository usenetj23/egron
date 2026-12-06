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
        filter.conditions = [MonitorCondition(field: .country, text: "US")]
        #expect(filter.isActive)
        let us = T.flow(T.slack, host: "a.example", ip: "203.0.113.1")
        let pl = T.flow(T.slack, host: "b.example", ip: "203.0.113.2", cc: "PL", country: "Poland")
        #expect(filter.accepts(us) && !filter.accepts(pl))
        #expect(CountryFlagText.emoji("pl") == "🇵🇱")
    }

    @Test func conditionsCombineValuesAsAlternativesAndConditionsAsAll() {
        let web = T.flow(T.slack, host: "a.example", ip: "203.0.113.1", port: 443)
        let plain = T.flow(T.slack, host: "b.example", ip: "203.0.113.2", cc: "PL", country: "Poland", port: 80)
        let ssh = T.flow(T.browser, host: "c.example", ip: "203.0.113.3", port: 22)
        var filter = MonitorFilter()
        filter.conditions = [MonitorCondition(field: .port, text: "https, http")]
        #expect(filter.accepts(web) && filter.accepts(plain) && !filter.accepts(ssh))
        filter.conditions.append(MonitorCondition(field: .country, op: .notEquals, text: "PL"))
        #expect(filter.accepts(web) && !filter.accepts(plain), "port is https or http, country is not PL")
        filter.conditions.append(MonitorCondition(field: .application, text: "slack"))
        #expect(filter.accepts(web) && !filter.accepts(ssh))
    }

    @Test func anEmptyConditionFiltersNothingAndIsNotActive() {
        var filter = MonitorFilter()
        filter.conditions = [MonitorCondition()]
        #expect(!filter.isActive)
        #expect(filter.accepts(T.flow(T.slack, host: "a.example", ip: "203.0.113.1")))
    }

    @Test func portsAcceptNumbersRangesAndNames() {
        let c = T.flow(T.slack, host: "a.example", ip: "203.0.113.1", port: 8080)
        #expect(MonitorCondition(field: .port, text: "8000-8100").accepts(c))
        #expect(MonitorCondition(field: .port, text: "8080").accepts(c))
        #expect(!MonitorCondition(field: .port, text: "https").accepts(c))
        #expect(MonitorCondition(field: .port, op: .notEquals, text: "https").accepts(c))
    }

    @Test func textColumnsCompareWholeOrPartOfAValue() {
        let c = T.flow(T.slack, host: "api.github.com", ip: "203.0.113.1")
        #expect(MonitorCondition(field: .host, op: .equals, text: "api.github.com").accepts(c))
        #expect(!MonitorCondition(field: .host, op: .equals, text: "github.com").accepts(c))
        #expect(MonitorCondition(field: .host, op: .endsWith, text: "github.com").accepts(c))
        #expect(MonitorCondition(field: .host, op: .startsWith, text: "api.").accepts(c))
        #expect(MonitorCondition(field: .host, op: .contains, text: "hub").accepts(c))
        #expect(!MonitorCondition(field: .host, op: .notContains, text: "hub").accepts(c))
        #expect(MonitorCondition(field: .port, op: .equals, text: "443").accepts(c))
        #expect(MonitorCondition.Field.port.operators == [.equals, .notEquals])
    }

    @Test func aRightClickAddsAnAlternativeToTheSameCondition() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.addMonitorCondition(.application, value: "Zen")
        m.addMonitorCondition(.application, value: "Slack")
        m.addMonitorCondition(.application, value: "zen")
        m.addMonitorCondition(.application, .notEquals, value: "curl")
        #expect(m.monitorFilter.conditions.count == 2)
        #expect(m.monitorFilter.conditions[0].values == ["Zen", "Slack"])
    }

    @Test func choicesComeFromTheConnectionsSeen() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.flows = [:]
        for c in [T.flow(T.slack, host: "a.example.com", ip: "203.0.113.1"), T.flow(T.browser, host: "b.example.com", ip: "203.0.113.2", cc: "PL", country: "Poland")] {
            m.flows[c.id] = c
        }
        m.rebuildConnections()
        #expect(m.monitorChoices(for: .application).map(\.value).sorted() == ["Browser", "Slack"])
        #expect(m.monitorChoices(for: .country).map(\.value).sorted() == ["PL", "US"])
        #expect(m.monitorChoices(for: .host).map(\.value) == ["example.com"])
    }
}

