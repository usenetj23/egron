import Foundation
import Testing
@testable import EgronCore

/// Edge cases of rule evaluation, blocklist feeds and rule file import: the cached evaluator follows every setting
/// that changes a verdict, geo conditions behave the same in the app and the filter, feeds refresh on their own
/// schedule, URL entries on IP literals block that address, imports never widen or multiply rules unboundedly, and
/// feed credentials stay out of serialised lists.
@Suite("Rule engine hardening") struct RuleEngineHardeningTests {

    private func profile(with lists: [Blocklist]) -> Profile {
        var p = Fx.profileAll
        p.enabledBlocklistIDs = Set(lists.map(\.id))
        return p
    }

    // MARK: - Cached evaluator

    @Test func cachedEvaluatorFollowsLockdown() {
        let evaluator = CachedRuleEvaluator()
        var config = FilterConfiguration(groups: [Fx.group], profile: Fx.profileAll, mode: .silentAllow)
        #expect(evaluator.evaluate(Fx.req(), configuration: config, now: Fx.t0).action == .allow)
        config.lockdown = true
        let v = evaluator.evaluate(Fx.req(), configuration: config, now: Fx.t0)
        #expect(v.action == .deny)
        #expect(v.source == .lockdown)
    }

    @Test func cachedEvaluatorFollowsMonitorOnly() {
        let evaluator = CachedRuleEvaluator()
        var config = FilterConfiguration(rules: [Fx.rule(.deny)], groups: [Fx.group], profile: Fx.profileAll)
        #expect(evaluator.evaluate(Fx.req(), configuration: config, now: Fx.t0).action == .deny)
        config.monitorOnly = true
        #expect(evaluator.evaluate(Fx.req(), configuration: config, now: Fx.t0).action == .allow)
    }

    @Test func cachedEvaluatorFollowsBlocklistScope() {
        let evaluator = CachedRuleEvaluator()
        var list = Fx.blocklist(["wss-primary.slack.com"])
        let all = FilterConfiguration(groups: [Fx.group], blocklists: [list], profile: profile(with: [list]), mode: .silentAllow)
        #expect(evaluator.evaluate(Fx.req(), configuration: all, now: Fx.t0).action == .deny)
        list.scope = .browsersOnly   // Slack is not a browser
        let scoped = FilterConfiguration(groups: [Fx.group], blocklists: [list], profile: profile(with: [list]), mode: .silentAllow)
        #expect(evaluator.evaluate(Fx.req(), configuration: scoped, now: Fx.t0).action == .allow)
    }

    @Test func fingerprintCoversBlocklistExceptionsAndReviewState() {
        var rule = Fx.rule(.allow, server: .domain("example.com"))
        let base = FilterConfiguration(rules: [rule], groups: [Fx.group]).fingerprint
        rule.exceptionForBlocklistID = UUID()
        #expect(FilterConfiguration(rules: [rule], groups: [Fx.group]).fingerprint != base)
        rule.exceptionForBlocklistID = nil
        rule.isUnapproved = true
        #expect(FilterConfiguration(rules: [rule], groups: [Fx.group]).fingerprint != base)
    }

    // MARK: - Geo conditions

    /// Without a database neither side matches a location rule; with the same database both reach the same verdict.
    @Test func geoConditionVerdictMatchesTheFilter() {
        var rule = Fx.rule(.deny)
        rule.condition.geo = .countries(["US"])
        let config = FilterConfiguration(rules: [rule], groups: [Fx.group], profile: Fx.profileAll, mode: .silentAllow)
        #expect(CachedRuleEvaluator().evaluate(Fx.req(), configuration: config, now: Fx.t0)
                == RuleEngine(config).evaluate(Fx.req(), now: Fx.t0))

        let countries = CountryDatabaseStore(contentsOf: GeoIPTests.countryDB)
        let lookup: @Sendable (String) -> String? = { countries.countryCode(ip: $0) }
        let request = Fx.req(ip: "8.8.8.8")
        let app = CachedRuleEvaluator(countryLookup: lookup).evaluate(request, configuration: config, now: Fx.t0)
        let filter = RuleEngine(config, countryLookup: lookup).evaluate(request, now: Fx.t0)
        #expect(app == filter)
        #expect(filter.action == .deny)
    }

    // MARK: - Subscription schedule

    @Test func listIntervalDecidesWhenAListIsDue() {
        let url = URL(string: "https://feeds.example/list.txt")!
        let hourly = Blocklist(name: "Hourly", source: .remote(url: url),
                               checkedAt: Fx.t0.addingTimeInterval(-2 * 3_600), subscriptionInterval: 3_600)
        #expect(BlocklistDownload.isDue(hourly, now: Fx.t0))
        let weekly = Blocklist(name: "Default", source: .remote(url: url), checkedAt: Fx.t0.addingTimeInterval(-2 * 3_600))
        #expect(!BlocklistDownload.isDue(weekly, now: Fx.t0))
    }

    @Test func downloadedListCarriesItsHeaderInterval() throws {
        let body = Data("# Title: Feed\n# Expires: 12 hours\nbad.example\n".utf8)
        #expect(try BlocklistDownload.read(body).refreshInterval == 12 * 3_600)
        #expect(try BlocklistDownload.read(Data("bad.example\n".utf8)).refreshInterval == nil)
    }

    @Test func headerIntervalReadsAdblockCommentsAndRejectsNonsense() {
        #expect(BlocklistSubscription.refreshInterval(from: "[Adblock Plus 2.0]\n! Expires: 4 days (update frequency)\n||a.example^") == TimeInterval(4 * 86_400))
        #expect(BlocklistSubscription.refreshInterval(from: "! Title: X\n! Expires: 1 day (update frequency)\n||a.example^") == 86_400)
        #expect(BlocklistSubscription.refreshInterval(from: "\n# Expires: 6 hours\na.example") == TimeInterval(6 * 3_600))
        #expect(BlocklistSubscription.refreshInterval(from: "# Expires: nan hours\na.example") == nil)
        #expect(BlocklistSubscription.refreshInterval(from: "# Expires: -3 days\na.example") == nil)
    }

    // MARK: - URL entries

    @Test func urlEntryOnAnIPLiteralBlocksThatAddress() {
        let list = Fx.blocklist(["http://203.0.113.24/login.php"])
        #expect(list.entries.first?.kind == .url)
        let engine = RuleEngine(FilterConfiguration(groups: [Fx.group], blocklists: [list], profile: profile(with: [list]),
                                                    mode: .silentAllow))
        #expect(engine.evaluate(Fx.req(host: nil, ip: "203.0.113.24"), now: Fx.t0).action == .deny)
        #expect(engine.evaluate(Fx.req(host: nil, ip: "203.0.113.25"), now: Fx.t0).action == .allow)
    }

    @Test func urlEntryOnAHostNameStillBlocksTheHost() {
        let list = Fx.blocklist(["hxxps://phish.example/a/b"])
        let engine = RuleEngine(FilterConfiguration(groups: [Fx.group], blocklists: [list], profile: profile(with: [list]),
                                                    mode: .silentAllow))
        #expect(engine.evaluate(Fx.req(host: "phish.example", ip: "198.51.100.7"), now: Fx.t0).action == .deny)
    }

    // MARK: - Rule file ports

    private func ports(_ value: String) throws -> RuleFileImport.Result {
        try RuleFileImport.parse(Data(#"{"rules":[{"action":"allow","process":"/usr/bin/curl","remote-hosts":"a.example","ports":\#(value)}]}"#.utf8))
    }

    @Test func numericPortsAreRead() throws {
        #expect(try ports("443").rules.map(\.condition.port) == [.single(443)])
    }

    @Test func unusablePortsSkipTheRuleInsteadOfWidening() throws {
        for value in [#""https""#, #""0""#, #""90-80""#, "true", "[443]"] {
            let json = #"{"rules":[{"action":"allow","process":"/usr/bin/curl","remote-hosts":"a.example","ports":\#(value)},{"action":"deny","remote-hosts":"b.example"}]}"#
            let result = try RuleFileImport.parse(Data(json.utf8))
            #expect(result.rules.count == 1, "ports \(value)")
            #expect(result.rules.first?.condition.server == .host("b.example"))
            #expect(result.skippedRules == 1)
            #expect(!result.warnings.isEmpty)
        }
    }

    @Test func anyAndUsableTokensKeepTheirMeaning() throws {
        #expect(try ports(#""any""#).rules.map(\.condition.port) == [.any])
        #expect(try ports(#""80, 0, 90-80, 8000-8080""#).rules.map(\.condition.port) == [.single(80), .range(8000, 8080)])
    }

    @Test func everyImportedRulePassesValidation() throws {
        let json = #"{"rules":[{"action":"deny","remote-hosts":"a.example","ports":"90-80,0,22"}]}"#
        let result = try RuleFileImport.parse(Data(json.utf8))
        #expect(!result.rules.isEmpty)
        for r in result.rules { #expect(RuleValidator.validate(r).isEmpty) }
    }

    // MARK: - Rule file size

    @Test func expansionStopsAtTheRuleCap() throws {
        let hosts = (0..<1000).map { "\"h\($0).example\"" }.joined(separator: ",")
        let ports = (1...1000).map(String.init).joined(separator: ",")
        let json = #"{"rules":[{"action":"deny","remote-hosts":[\#(hosts)],"ports":"\#(ports)"},{"action":"deny","remote-hosts":"small.example"}]}"#
        let result = try RuleFileImport.parse(Data(json.utf8))
        #expect(result.rules.count <= RuleFileImport.maxRules)
        #expect(result.rules.map(\.condition.server) == [.host("small.example")])
        #expect(result.skippedRules == 1)
        #expect(result.warnings.contains { $0.contains("\(RuleFileImport.maxRules)") })
    }

    @Test func listNamesCarryTheFileName() throws {
        let json = #"{"name":"Work","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["a.example"]}}]}"#
        #expect(try RuleFileImport.parse(Data(json.utf8)).blocklists.map(\.name) == ["Work (list 1)"])
    }

    // MARK: - Feed credentials

    @Test func feedKeyIsNeverEncoded() throws {
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!),
                             feedAuth: FeedAuth(username: "user", apiKey: "s3cret-key"))
        let json = String(decoding: try JSONEncoder().encode(list), as: UTF8.self)
        #expect(!json.contains("s3cret-key"))
        #expect(json.contains("user"))
    }

    @Test func feedKeySavedByEarlierBuildsStillDecodes() throws {
        let legacy = #"{"username":"user","apiKey":"old-key"}"#
        let auth = try JSONDecoder().decode(FeedAuth.self, from: Data(legacy.utf8))
        #expect(auth == FeedAuth(username: "user", apiKey: "old-key"))
    }

    @Test func configurationSentToTheFilterCarriesNoCredentials() {
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!),
                             entries: [BlocklistEntry("a.example")!], feedAuth: FeedAuth(username: "user", apiKey: "k"))
        var shipping = BlocklistShipping()
        let update = shipping.update(for: FilterConfiguration(groups: [Fx.group], blocklists: [list]))
        #expect(update.configuration.blocklists.allSatisfy { $0.feedAuth == nil })
    }

    @Test func inMemoryCredentialStoreKeepsKeysPerList() throws {
        let store = InMemoryFeedCredentialStore()
        let a = UUID(), b = UUID()
        try store.setAPIKey("ka", for: a)
        #expect(store.apiKey(for: a) == "ka")
        #expect(store.apiKey(for: b) == nil)
        store.removeAPIKey(for: a)
        #expect(store.apiKey(for: a) == nil)
    }
}
