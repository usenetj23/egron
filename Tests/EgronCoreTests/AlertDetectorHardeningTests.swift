import Foundation
import Testing
@testable import EgronCore

// Attack-pattern feeding, custom rule matching, Sigma conditions and alert identity:
// the edge cases the detectors must get right on real, aggregated flow history.

private let mib: UInt64 = 1_024 * 1_024
private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

private func conn(_ app: String = "Chrome", host: String? = nil, ip: String, port: UInt16 = 443,
                  sent: UInt64 = 0, received: UInt64 = 0, direction: TrafficDirection = .outgoing,
                  first: Date, last: Date, count: Int = 1) -> Connection {
    Connection(app: AppIdentity(name: app, path: "/Applications/\(app).app", signing: CodeSigning(kind: .unsigned)),
               endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp), direction: direction,
               bytesSent: sent, bytesReceived: received, connectionCount: count,
               firstSeen: first, lastSeen: last,
               verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
}

@Suite("Alert detector hardening")
struct AlertDetectorHardeningTests {

    // MARK: - Attack patterns

    @Test("Downloaded bytes never count as exfiltration")
    func downloadIsNotExfiltration() {
        var engine = PatternEngine()
        var confirmed: [ThreatPattern] = []
        for port in [443, 8443, 4443] as [UInt16] {
            let c = conn(ip: "17.253.1.1", port: port, sent: 1_000, received: 300 * mib, first: t0, last: t0)
            confirmed += engine.observe(PatternFeed(c))
        }
        #expect(!confirmed.contains { $0.kind == .exfiltrationBurst })
    }

    @Test("Sent bytes still confirm an exfiltration burst")
    func uploadIsExfiltration() {
        var engine = PatternEngine()
        var confirmed: [ThreatPattern] = []
        for port in [443, 8443, 4443] as [UInt16] {
            let c = conn(ip: "198.51.100.9", port: port, sent: 100 * mib, first: t0, last: t0)
            confirmed += engine.observe(PatternFeed(c))
        }
        #expect(confirmed.contains { $0.kind == .exfiltrationBurst })
    }

    @Test("Events newer than the observation time do not join its window")
    func newestFirstFeedDoesNotCollapseHoursIntoOneWindow() {
        var engine = PatternEngine()
        var confirmed: [ThreatPattern] = []
        for i in (0 ..< 12).reversed() {
            let at = t0.addingTimeInterval(Double(i) * 3_600)
            let c = conn(ip: "198.51.100.7", port: UInt16(1_000 + i), first: at, last: at)
            confirmed += engine.observe(PatternFeed(c))
        }
        #expect(!confirmed.contains { $0.kind == .portScan })
    }

    @Test("A feed carrying many connections counts each of them")
    func aggregatedAttemptsReachBruteForce() {
        var engine = PatternEngine()
        let c = conn("ssh", ip: "198.51.100.22", port: 22, first: t0, last: t0.addingTimeInterval(50), count: 500)
        let (feed, _) = PatternFeedCursor.delta(for: c, previous: nil, window: engine.window)
        let confirmed = feed.map { engine.observe($0) } ?? []
        #expect(confirmed.contains { $0.kind == .bruteForce })
    }

    @Test("The cursor feeds only what a flow record gained since the last pass")
    func cursorFeedsDeltas() throws {
        let first = conn(ip: "198.51.100.30", port: 22, sent: 100, first: t0, last: t0.addingTimeInterval(10), count: 4)
        let (feed1, cursor1) = PatternFeedCursor.delta(for: first, previous: nil, window: 60)
        #expect(feed1?.count == 4 && feed1?.bytes == 100)

        let same = PatternFeedCursor.delta(for: first, previous: cursor1, window: 60)
        #expect(same.feed == nil)

        let grown = conn(ip: "198.51.100.30", port: 22, sent: 250, first: t0, last: t0.addingTimeInterval(70), count: 9)
        let (feed2, _) = PatternFeedCursor.delta(for: grown, previous: cursor1, window: 60)
        let delta = try #require(feed2)
        #expect(delta.count == 5 && delta.bytes == 150 && delta.timestamp == t0.addingTimeInterval(70))
    }

    @Test("A long-lived record seen for the first time counts as one connection without bytes")
    func longLivedRecordIsNotOneBurst() {
        let old = conn(ip: "198.51.100.31", port: 22, sent: 900 * mib, first: t0.addingTimeInterval(-86_400), last: t0, count: 800)
        let (feed, _) = PatternFeedCursor.delta(for: old, previous: nil, window: 60)
        #expect(feed?.count == 1 && feed?.bytes == 0)
    }

    @Test("Local network, resolvers and resolver ports are never fed or blocked")
    func protectedTargets() {
        #expect(AttackPatternGuard.isProtected(entity: "192.168.1.1"))
        #expect(AttackPatternGuard.isProtected(entity: "127.0.0.1"))
        #expect(AttackPatternGuard.isProtected(entity: "fe80::1"))
        #expect(AttackPatternGuard.isProtected(entity: "1.1.1.1"))
        #expect(AttackPatternGuard.isProtected(entity: ""))
        #expect(!AttackPatternGuard.isProtected(entity: "203.0.113.66"))
        #expect(!AttackPatternGuard.shouldFeed(conn(ip: "203.0.113.5", port: 53, first: t0, last: t0)))
        #expect(!AttackPatternGuard.shouldFeed(conn(ip: "10.0.0.2", port: 445, first: t0, last: t0)))
        #expect(AttackPatternGuard.shouldFeed(conn(ip: "203.0.113.5", port: 443, first: t0, last: t0)))
    }

    // MARK: - Custom rules

    @Test("“≠” with several values means none of them")
    func notEqualsWithListMeansNoneOf() {
        let clause = CustomRuleClause(field: .processName, op: .notEquals, values: ["Safari", "Chrome"])
        #expect(clause.matches(conn("Safari", ip: "203.0.113.5", first: t0, last: t0)) == false)
        #expect(clause.matches(conn("Chrome", ip: "203.0.113.5", first: t0, last: t0)) == false)
        #expect(clause.matches(conn("curl", ip: "203.0.113.5", first: t0, last: t0)))
    }

    @Test("Replacing a rule keeps its position, enabled state and counters")
    func replaceKeepsPositionAndCounters() throws {
        let first = CustomAlertRule(title: "First", isEnabled: false,
                                    clauses: [CustomRuleClause(field: .processName, op: .equals, values: ["curl"])],
                                    hitCount: 7, lastHitAt: t0)
        let second = CustomAlertRule(title: "Second", clauses: [CustomRuleClause(field: .remotePort, op: .equals, values: ["22"])])
        var set = CustomAlertRuleSet([first, second])
        let edited = CustomAlertRule(id: first.id, title: "First edited",
                                     clauses: [CustomRuleClause(field: .processName, op: .equals, values: ["wget"])])
        try set.replace(edited)
        #expect(set.rules.map(\.id) == [first.id, second.id])
        let stored = set.rules[0]
        #expect(stored.title == "First edited" && stored.clauses == edited.clauses)
        #expect(stored.isEnabled == false && stored.hitCount == 7 && stored.lastHitAt == t0)
        #expect(throws: CustomRuleProblem.self) {
            try set.replace(CustomAlertRule(title: "Missing", clauses: edited.clauses))
        }
    }

    // MARK: - Sigma conditions

    @Test("`selection and not filter` imports the selection and leaves the filter out")
    func sigmaSelectionAndNotFilterKeepsSelection() throws {
        let yaml = """
        title: Curl to evil
        detection:
          selection:
            Image|endswith: curl
            DestinationHostname: evil.example
          filter:
            DestinationHostname: good.example
          condition: selection and not filter
        """
        let result = try SigmaImport.convert(yaml)
        let hosts = result.rules.flatMap(\.clauses).filter { $0.field == .domainOrSNI }.flatMap(\.values)
        #expect(hosts.contains("evil.example"))
        #expect(!hosts.contains("good.example"))
        #expect(result.warnings.contains { $0.contains("negation") })
    }

    @Test("`a and b` becomes one rule with both conditions")
    func sigmaAndOfSelectionsIsOneRule() throws {
        let yaml = """
        title: Both
        detection:
          sel_a:
            Image|endswith: curl
          sel_b:
            DestinationPort: 4444
          condition: sel_a and sel_b
        """
        let result = try SigmaImport.convert(yaml)
        #expect(result.rules.count == 1)
        #expect(result.rules.allSatisfy { $0.clauses.count == 2 })
    }

    @Test("Mixing and with or imports nothing and says why")
    func sigmaMixedConditionIsRefused() throws {
        let yaml = """
        title: Mixed
        detection:
          sel_a:
            Image|endswith: curl
          sel_b:
            DestinationPort: 4444
          sel_c:
            DestinationPort: 31337
          condition: sel_a and sel_b or sel_c
        """
        let result = try SigmaImport.convert(yaml)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("mixing") })
    }

    @Test("`1 of sel*` picks every selection with that prefix")
    func sigmaPrefixPattern() throws {
        let yaml = """
        title: Ports
        detection:
          sel_a:
            DestinationPort: 4444
          sel_b:
            DestinationPort: 31337
          other:
            DestinationPort: 80
          condition: 1 of sel*
        """
        let result = try SigmaImport.convert(yaml)
        #expect(result.rules.compactMap { $0.clauses.first?.values.first }.sorted() == ["31337", "4444"])
    }

    // MARK: - Alert identity

    @Test("The feed holds one alert per id, with every application kept")
    func engineDoesNotEmitDuplicateAlertIDs() {
        let a = conn("Safari", host: "plain.example", ip: "203.0.113.9", port: 80, sent: 10, first: t0, last: t0)
        let b = conn("curl", host: "plain.example", ip: "203.0.113.9", port: 80, sent: 10, first: t0, last: t0)
        let alerts = SecurityAlertEngine.evaluate(connections: [a, b], now: t0)
        let ids = alerts.map(\.id)
        #expect(Set(ids).count == ids.count)
        #expect(alerts.first { $0.kind == .cleartext }?.appNames == ["Safari", "curl"])
    }
}
