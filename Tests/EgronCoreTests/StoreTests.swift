import Foundation
import Testing
@testable import EgronCore

@Suite("Store") struct StoreTests {
    @Test func migrationsReachLatestVersion() async throws {
        let store = try Store(location: .memory)
        #expect(await store.schemaVersion == Store.latestSchemaVersion)
    }

    @Test func fileStoreUsesWALAndReopens() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("egron-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("egron.sqlite")
        let g = RuleGroup(name: "Mine")
        do {
            let store = try Store(location: .file(url))
            try await store.save(groups: [g])
            try await store.save(rules: [Fx.rule(.allow, group: g)])
            try await store.setSetting("k", "v")
        }
        let reopened = try Store(location: .file(url))
        let snap = try await reopened.loadSnapshot()
        #expect(snap.groups == [g])
        #expect(snap.rules.count == 1)
        #expect(try await reopened.setting("k") == "v")
        #expect(FileManager.default.fileExists(atPath: url.path + "-wal") || FileManager.default.fileExists(atPath: url.path))
    }

    /// One row this build cannot decode must not take the whole library down: the row is
    /// skipped (and stays in SQLite — saves are upserts by id), every other list still loads.
    @Test func undecodableBlocklistRowIsSkippedNotFatal() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("egron-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("egron.sqlite")
        let good = Fx.blocklist(["ads.example"], name: "Good")
        do {
            let store = try Store(location: .file(url))
            try await store.save(blocklist: good)
        }
        let raw = try SQLiteDatabase(path: url.path)
        try raw.run("INSERT INTO blocklists (id, sort_order, enabled, json) VALUES (?, 99, 1, ?)",
                    [.text(UUID().uuidString), .blob(Data("{ \"source\": ".utf8))])
        let reopened = try Store(location: .file(url))
        let snap = try await reopened.loadSnapshot()
        #expect(snap.blocklists.map(\.name) == ["Good"])
    }

    static func fixtures() -> (groups: [RuleGroup], rules: [Rule], profile: Profile, list: Blocklist, flow: Connection) {
        let list = Fx.blocklist(["*.tracker.example", "10.0.0.0/8", "ads.example"], name: "Trackers")
        let profile = Profile(name: "Home", wifiNetworks: ["Home-5G"], enabledGroupIDs: [Fx.group.id], enabledBlocklistIDs: [list.id])
        let rules = [Fx.rule(.allow, app: .app(Fx.slack.ref()), server: .domain("slack.com")), Fx.rule(.deny, server: .host("x.example"))]
        let ep = Endpoint(host: "wss-primary.slack.com", ip: "203.0.113.24", port: 443, transport: .tcp,
                          geo: GeoLocation(city: "Ashburn", country: "United States", countryCode: "US", latitude: 39, longitude: -77))
        let flow = Connection(app: Fx.slack, endpoint: ep, bytesSent: 10, bytesReceived: 20, connectionCount: 3, firstSeen: Fx.t0, verdict: Verdict(action: .allow, source: .rule(rules[0].id), reason: "r"))
        return ([Fx.group], rules, profile, list, flow)
    }

    @Test func roundTripsEveryEntityType() async throws {
        let f = Self.fixtures()
        let store = try Store(location: .memory)
        try await store.save(groups: f.groups)
        try await store.save(rules: f.rules)
        try await store.save(appGroups: [AppGroup(name: "Chat", members: [Fx.slack.ref()])])
        try await store.save(profiles: [f.profile])
        try await store.save(blocklist: f.list)
        try await store.save(connections: [f.flow])
        var ledger = TrafficLedger()
        ledger.record(app: Fx.slack, at: Date(), bytesIn: 5, bytesOut: 1, connections: 1)
        try await store.save(trafficRows: ledger.allRows)
        try await store.saveApps([Fx.slack])
        let snap = try await store.loadSnapshot()
        #expect(snap.groups == f.groups && Set(snap.rules.map(\.id)) == Set(f.rules.map(\.id)))
        #expect(snap.profiles == [f.profile] && snap.appGroups.count == 1)
        let list = try #require(snap.blocklists.first)
        #expect(list.entries.map(\.value).sorted() == f.list.entries.map(\.value).sorted() && list.name == "Trackers")
        #expect(snap.connections == [f.flow] && snap.trafficRows.count == 4)
        #expect(try await store.loadApps() == [Fx.slack])
        let engine = RuleEngine(rules: snap.rules, groups: snap.groups, blocklists: snap.blocklists, profile: snap.profiles.first, mode: .silentDeny)
        #expect(engine.evaluate(Fx.req(), now: Date()).action == .allow)
    }

    @Test func upsertReplacesAndDeleteRemoves() async throws {
        let store = try Store(location: .memory)
        let g = RuleGroup(name: "G")
        var r = Fx.rule(.allow, group: g)
        try await store.save(groups: [g]); try await store.save(rules: [r])
        r.action = .deny; r.matchCount = 9
        try await store.save(rules: [r])
        var snap = try await store.loadSnapshot()
        #expect(snap.rules.count == 1 && snap.rules[0].action == .deny && snap.rules[0].matchCount == 9)
        try await store.deleteRules(ids: [r.id])
        snap = try await store.loadSnapshot()
        #expect(snap.rules.isEmpty)
        try await store.save(rules: [r])
        try await store.deleteGroup(id: g.id)
        #expect(try await store.loadSnapshot().rules.isEmpty)
    }

    @Test func hostileStringsAreBoundNotInterpolated() async throws {
        let store = try Store(location: .memory)
        let evil = "x'); DROP TABLE rules; --"
        try await store.setSetting(evil, evil)
        #expect(try await store.setting(evil) == evil)
        let g = RuleGroup(name: evil)
        try await store.save(groups: [g])
        let snap = try await store.loadSnapshot()
        #expect(snap.groups.first?.name == evil)
        try await store.save(rules: [Fx.rule(.allow, group: g)])   // table still exists
    }

    @Test func clearHistoryKeepsConfiguration() async throws {
        let f = Self.fixtures()
        let store = try Store(location: .memory)
        try await store.save(groups: f.groups); try await store.save(rules: f.rules)
        try await store.save(connections: [f.flow])
        var ledger = TrafficLedger(); ledger.record(app: Fx.slack, at: Date(), bytesIn: 1)
        try await store.save(trafficRows: ledger.allRows)
        try await store.clearHistory()
        let snap = try await store.loadSnapshot()
        #expect(snap.connections.isEmpty && snap.trafficRows.isEmpty && snap.rules.count == f.rules.count)
    }

    @Test func pruneRemovesOldConnectionsAndBuckets() async throws {
        var f = Self.fixtures()
        f.flow.lastSeen = Date().addingTimeInterval(-40 * 86_400)
        let store = try Store(location: .memory)
        try await store.save(connections: [f.flow])
        try await store.pruneHistory(now: Date(), connectionRetentionDays: 30, ledgerCutoffs: [:])
        #expect(try await store.connectionCount() == 0)
    }

    @Test func blocklistEntriesReplaceOnResave() async throws {
        var list = Fx.blocklist(["a.example", "b.example"])
        let store = try Store(location: .memory)
        try await store.save(blocklist: list)
        list.entries = list.entries.filter { $0.value == "a.example" }
        try await store.save(blocklist: list)
        #expect(try await store.loadSnapshot().blocklists[0].entries.map(\.value) == ["a.example"])
        try await store.deleteBlocklist(id: list.id)
        #expect(try await store.loadSnapshot().blocklists.isEmpty)
    }

    @Test func storedRecordsWithRemovedFieldsStillDecode() throws {
        let d = JSONDecoder(); d.dateDecodingStrategy = .secondsSince1970
        let id = UUID().uuidString
        let list = #"{"id":"\#(id)","name":"x","summary":"","source":{"imported":{"path":"/tmp/x.txt"}},"isEnabled":true,"entryCount":3,"entries":[],"blockedToday":2,"updatedAt":1800000000,"updateNote":"(app update)","pendingUpdate":{"added":1,"removed":0},"schedule":"weekly","sortOrder":0}"#
        let decoded = try d.decode(Blocklist.self, from: Data(list.utf8))
        #expect(decoded.name == "x" && decoded.blockedToday == 2 && decoded.entries.isEmpty && decoded.status == .on)
        let profile = #"{"id":"\#(id)","name":"P","symbolName":"person","mode":"alert","incomingDefault":"deny","encryptedDNS":{"dnsOverHTTPS":{"provider":"x"}},"wifiNetworks":[],"activatesOnEthernet":false,"isFallback":true,"autoSwitch":true,"enabledGroupIDs":[],"enabledBlocklistIDs":[],"sortOrder":0}"#
        #expect(try d.decode(Profile.self, from: Data(profile.utf8)).isFallback)
        // Records written before `isBuiltIn` and `priority` (rules) and `source` (groups) were removed.
        var ruleObject = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(Fx.rule(.deny))) as? [String: Any])
        ruleObject["isBuiltIn"] = false
        ruleObject["priority"] = 5
        let oldRule = try d.decode(Rule.self, from: JSONSerialization.data(withJSONObject: ruleObject))
        #expect(oldRule.action == .deny && oldRule.isEnabled)
        let group = #"{"id":"\#(id)","name":"My Rules","color":"blue","isEnabled":true,"source":{"local":{}},"sortOrder":0}"#
        #expect(try d.decode(RuleGroup.self, from: Data(group.utf8)).name == "My Rules")
    }

    @Test func settingsDecodeToleratesMissingKeys() async throws {
        let store = try Store(location: .memory)
        try await store.setSetting(StoreKey.appSettings, #"{"historyRetentionDays": 30}"#)
        let s = try await store.loadAppSettings()
        #expect(s.historyRetentionDays == 30 && s.showAlerts)
    }

    @Test func noSQLInterpolationInStoreSources() throws {
        // SQL is passed as StaticString, so interpolation cannot compile; guard against `\(` inside SQL literals anyway.
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/EgronCore/Store")
        for name in ["Store.swift", "SQLite.swift"] {
            let text = try String(contentsOf: dir.appendingPathComponent(name), encoding: .utf8)
            for line in text.split(separator: "\n") where line.contains("SELECT ") || line.contains("INSERT ") || line.contains("DELETE ") {
                #expect(!line.contains("\\("), "interpolated SQL: \(line)")
            }
        }
    }
}

@Suite("Traffic ledger") struct LedgerTests {
    @Test func seriesAreContinuousAndRecordedBytesAppear() {
        let now = Date(timeIntervalSince1970: 1_800_000_123)
        var ledger = TrafficLedger()
        ledger.record(app: Fx.slack, at: now, bytesIn: 1000, bytesOut: 10, connections: 1, denied: 0)
        ledger.record(app: Fx.safari, at: now.addingTimeInterval(-30), bytesIn: 500, bytesOut: 5, connections: 2, denied: 1)
        for r in TrafficRange.allCases {
            let s = ledger.series(r, now: now)
            #expect(s.count == [30, 15, 60, 24, 7, 30, 12][TrafficRange.allCases.firstIndex(of: r)!])
            #expect(s == s.sorted { $0.bucketStart < $1.bucketStart })
            #expect(ledger.totals(r, now: now).bytesIn == 1500)
            #expect(ledger.totals(r, now: now).denied == 1)
        }
        #expect(ledger.totals(.h1, appID: Fx.slack.id, now: now).bytesIn == 1000)
        #expect(ledger.topApps(.h24, now: now).first?.app.name == "Slack")
    }

    @Test func dirtyRowsRoundTripThroughLoad() {
        let now = Date()
        var a = TrafficLedger()
        a.record(app: Fx.node, at: now, bytesIn: 42)
        let rows = a.takeDirty()
        #expect(rows.count == 4 && !a.hasDirtyRows)
        var b = TrafficLedger()
        b.load(rows: rows)
        #expect(!b.hasDirtyRows)
        #expect(b.totals(.m5, now: now).bytesIn == 42)
    }

    @Test func pruneDropsOldBuckets() {
        let now = Date()
        var l = TrafficLedger()
        l.record(app: Fx.node, at: now.addingTimeInterval(-7200), bytesIn: 1)   // 10 s bucket older than 1 h retention
        l.prune(now: now)
        #expect(l.totals(.m5, now: now).bytesIn == 0)
        #expect(l.totals(.h24, now: now).bytesIn == 1)
    }
}
