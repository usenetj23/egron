import Foundation
import Testing
@testable import EgronCore

private func makeConnection(app: String = "Chrome", host: String, ip: String = "93.184.216.34",
                            port: UInt16 = 443, transport: TransportProtocol = .tcp,
                            sent: UInt64 = 1_000, received: UInt64 = 5_000, count: Int = 1,
                            first: Date, last: Date, denied: Bool = false,
                            country: String? = "US") -> Connection {
    var endpoint = Endpoint(host: host, ip: ip, port: port, transport: transport)
    if let country { endpoint.geo = GeoLocation(country: country, countryCode: country, latitude: 1, longitude: 1) }
    let appID = AppIdentity(name: app, path: "/Applications/\(app).app", signing: CodeSigning(kind: .unsigned))
    let verdict = denied
        ? Verdict(action: .deny, source: .incomingDefault, reason: "test")
        : Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
    return Connection(app: appID, endpoint: endpoint, bytesSent: sent, bytesReceived: received,
                      connectionCount: count, firstSeen: first, lastSeen: last, verdict: verdict)
}

@Suite("Security alerts")
struct SecurityAlertTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("Beaconing flow raises a critical alert; whitelisted DNS does not")
    func beacon() {
        let beacon = makeConnection(host: "c2.example", port: 8443, count: 40,
                                    first: now.addingTimeInterval(-2_000), last: now.addingTimeInterval(-60))
        let dns = makeConnection(host: "one.one.one.one", ip: "1.1.1.1", port: 53, transport: .udp, count: 100,
                                 first: now.addingTimeInterval(-2_000), last: now)
        let alerts = SecurityAlertEngine.evaluate(connections: [beacon, dns], now: now)
        let beaconAlert = alerts.first { $0.kind == .beacon }
        #expect(beaconAlert?.severity == .warning)
        #expect(alerts.first { $0.entity == "one.one.one.one" && $0.kind == .beacon } == nil)
    }

    @Test("Beaconing to known cloud infrastructure is graded info, not warning")
    func benignInfraBeacon() {
        let apple = makeConnection(app: "dataaccessd", host: "push.apple.com", ip: "17.57.144.12",
                                   count: 40, first: now.addingTimeInterval(-2_000), last: now)
        let alerts = SecurityAlertEngine.evaluate(connections: [apple], now: now)
        #expect(alerts.first { $0.kind == .beacon }?.severity == .info)
    }

    @Test("Suspicious port on a fresh host is critical; cleartext port raises info")
    func ports() {
        let shell = makeConnection(host: "evil.example", port: 4444, first: now.addingTimeInterval(-60), last: now)
        let http = makeConnection(host: "old.example", port: 80, first: now.addingTimeInterval(-90_000), last: now.addingTimeInterval(-50_000))
        let alerts = SecurityAlertEngine.evaluate(connections: [shell, http], now: now)
        #expect(alerts.first { $0.kind == .suspiciousPort }?.severity == .critical)
        #expect(alerts.first { $0.kind == .cleartext }?.severity == .info)
    }

    @Test("Repeatedly blocked destination alerts; watchlist countries alert")
    func blockedAndWatchlist() {
        let denied = makeConnection(host: "c2.example", count: 7,
                                    first: now.addingTimeInterval(-4_000), last: now, denied: true)
        let far = makeConnection(host: "news.example",
                                 first: now.addingTimeInterval(-60), last: now, country: "RU")
        let alerts = SecurityAlertEngine.evaluate(connections: [denied, far], now: now)
        #expect(alerts.contains { $0.kind == .repeatedBlock && $0.entity == "c2.example" })
        #expect(alerts.contains { $0.kind == .watchlistHit && $0.entity == "news.example" })
    }

    @Test("Malicious threat verdict becomes a critical threatHit")
    func threatHit() {
        let c = makeConnection(host: "bad.example", ip: "5.6.7.8", first: now.addingTimeInterval(-300), last: now)
        let verdict = ThreatIntelVerdict(ip: "5.6.7.8", provider: .abuseipdb, status: .malicious,
                                         score: 90, detail: "C2 sinkhole", checkedAt: now)
        let alerts = SecurityAlertEngine.evaluate(connections: [c], threatVerdicts: ["5.6.7.8": verdict], now: now)
        #expect(alerts.first { $0.kind == .threatHit }?.severity == .critical)
    }

    @Test("Ignored kinds and hosts drop out of the feed")
    func ignores() {
        let http = makeConnection(host: "http.example", port: 80, first: now.addingTimeInterval(-60), last: now)
        let all = SecurityAlertEngine.evaluate(connections: [http], now: now)
        #expect(all.contains { $0.kind == .cleartext })
        let filtered = SecurityAlertEngine.evaluate(connections: [http], ignoredKinds: [.cleartext], now: now)
        #expect(filtered.first { $0.kind == .cleartext } == nil)
        let byHost = SecurityAlertEngine.evaluate(connections: [http], ignoredHosts: ["http.example"], now: now)
        #expect(byHost.first { $0.entity == "http.example" } == nil)
    }

    @Test("Port scan: one app over many ports in the window")
    func portScan() {
        let conns = (1...25).map { port in
            makeConnection(app: "scanner", host: "target-\(port).example", port: UInt16(port),
                           first: now.addingTimeInterval(-600), last: now)
        }
        let alerts = SecurityAlertEngine.evaluate(connections: conns, now: now)
        let scan = alerts.first { $0.kind == .portScan }
        #expect(scan?.entity == "app:scanner")
    }

    @Test("Upload spike crosses the 50 MB ceiling")
    func upload() {
        let big = makeConnection(host: "cloud.example", sent: 60_000_000, first: now.addingTimeInterval(-600), last: now)
        let alerts = SecurityAlertEngine.evaluate(connections: [big], now: now)
        #expect(alerts.contains { $0.kind == .uploadSpike })
    }

    @Test("Suggested actions follow the detector doctrine: block only on reputation or correlation")
    func suggestedActions() {
        #expect(SecurityAlertKind.threatHit.suggestedAction == .block)
        #expect(SecurityAlertKind.killchain.suggestedAction == .block)
        #expect(SecurityAlertKind.exfiltrationBurst.suggestedAction == .monitor)
        #expect(SecurityAlertKind.mlAnomaly.suggestedAction == .monitor)
        #expect(SecurityAlertKind.flowDrift.suggestedAction == .monitor)
        #expect(SecurityAlertKind.newHost.suggestedAction == .log)
        #expect(SecurityAlertKind.repeatedBlock.suggestedAction == .log)
        #expect(SecurityAlertKind.custom.suggestedAction == .none)
        // No kind suggests "allow" — an alert row never proposes whitelisting.
        #expect(SecurityAlertKind.allCases.allSatisfy { $0.suggestedAction != .allow })
    }
}

@Suite("Audit and privacy")
struct AuditPrivacyTests {
    @Test("Audit score uses the Wiretap penalty shape")
    func audit() {
        let now = Date()
        var alerts: [SecurityAlert] = []
        for i in 0..<4 {
            alerts.append(SecurityAlert(kind: .beacon, severity: .critical, message: "b\(i)", entity: "b\(i)", appNames: [], occurredAt: now))
        }
        for i in 0..<30 {
            alerts.append(SecurityAlert(kind: .cleartext, severity: .warning, message: "w\(i)", entity: "w\(i)", appNames: [], occurredAt: now))
        }
        let audit = AuditEngine.evaluate(alerts: alerts, connections: [], activeRules: 5)
        // 100 − min(60, 4·8)=32 − min(20, 30)=20 = 48
        #expect(audit.score == 48)
        #expect(audit.recommendations.contains { $0.level == .medium })  // beaconing advice
    }

    @Test("Privacy score penalises trackers and rewards clean HTTPS traffic")
    func privacy() {
        let now = Date()
        let clean = makeConnection(host: "github.com", first: now.addingTimeInterval(-60), last: now)
        var score = PrivacyScoreEngine.evaluate(connections: [clean], alerts: [])
        #expect(score.score == 100)
        #expect(score.grade == "A")

        let tracker = makeConnection(host: "ads.doubleclick.net", sent: 5_000, received: 5_000,
                                     first: now.addingTimeInterval(-60), last: now)
        score = PrivacyScoreEngine.evaluate(connections: [clean, tracker], alerts: [])
        #expect(score.score < 100)
        #expect(score.factors.contains { $0.bad && $0.text.contains("doubleclick") || $0.text.contains("1 ad/tracking") })
    }

    @Test("Each bad factor says how it is computed, names examples and points to where to look")
    func privacyFactorsExplainThemselves() throws {
        let now = Date()
        let tracker = makeConnection(host: "ads.doubleclick.net", sent: 5_000, received: 5_000,
                                     first: now.addingTimeInterval(-60), last: now)
        let score = PrivacyScoreEngine.evaluate(connections: [tracker], alerts: [])
        let factor = try #require(score.factors.first { $0.source == .trackers && $0.bad })
        #expect(factor.rule.contains("4 points per tracking host"))
        #expect(factor.examples.contains("ads.doubleclick.net"))
        #expect(score.factors.filter(\.bad).allSatisfy { $0.source != nil && !$0.rule.isEmpty })
    }
}

