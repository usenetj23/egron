import Foundation
import Testing
@testable import EgronCore

@Suite("Network owner database") struct NetworkOwnerTests {
    @Test func namesTheOwnerOfAPublicAddress() throws {
        let owners = NetworkOwnerDatabase()
        #expect(owners.owner(ip: "203.0.113.7") == nil)
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent(CityDatabase.Edition.asn.fileName)
        try MMDBFixture.owners().write(to: file)
        owners.load(contentsOf: file)
        #expect(owners.owner(ip: "203.0.113.7") == NetworkOwner(number: 64500, organization: "Example Networks Ltd"))
        #expect(owners.owner(ip: "192.168.1.1") == nil)
        #expect(owners.owner(ip: "example") == nil)
    }

    @Test func releaseNameFollowsDBIP() {
        #expect(CityDatabase.url(month: "2026-12", edition: .asn).lastPathComponent == "dbip-asn-lite-2026-12.mmdb.gz")
    }

    @Test func anOwnerDatabaseNeverAnswersLocations() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        try MMDBFixture.owners().write(to: dir.appendingPathComponent(CityDatabase.Edition.asn.fileName))
        let library = GeoIPLibrary(userFolder: dir, bundledFiles: [GeoIPTests.countryDB], worldMap: GeoIPTests.worldMap)
        #expect(library.countryDatabaseURL?.standardizedFileURL == GeoIPTests.countryDB.standardizedFileURL)
        #expect(library.info?.url.standardizedFileURL == GeoIPTests.countryDB.standardizedFileURL)
        #expect(library.ownerDatabaseURL?.lastPathComponent == CityDatabase.Edition.asn.fileName)
    }
}

@Suite("Connection advisor") struct ConnectionAdvisorTests {
    private func past(_ action: RuleAction, domain: String, app: AppIdentity = Fx.slack, times: Int = 1) -> [Rule] {
        (0..<times).map { i in
            Rule(action: action, condition: RuleCondition(app: .app(app.ref()), server: .host("h\(i).\(domain)"), port: .single(443)),
                 groupID: Fx.group.id)
        }
    }

    @Test func staysUndecidedWithNothingToGoOn() {
        let advice = ConnectionAdvisor(rules: []).advise(Fx.req(), signals: .init())
        #expect(advice.recommendation == nil)
    }

    @Test func aKnownBadAddressSuggestsDeny() {
        let advice = ConnectionAdvisor(rules: []).advise(Fx.req(), signals: .init(threat: .malicious))
        #expect(advice.recommendation == .deny)
        #expect(advice.reasons.contains { $0.contains("reputation") })
    }

    @Test func aTrackerSuggestsDenyUnlessAppsNeedIt() {
        let advisor = ConnectionAdvisor(rules: [])
        #expect(advisor.advise(Fx.req(), signals: .init(tracker: "Ads (Example)")).recommendation == .deny)
        #expect(advisor.advise(Fx.req(), signals: .init(tracker: "Push (Example)", trackerIsNeeded: true)).recommendation != .deny)
    }

    @Test func learnsFromTheUsersOwnAnswers() {
        let denied = ConnectionAdvisor(rules: past(.deny, domain: "telemetry.example", times: 3))
        #expect(denied.advise(Fx.req(host: "new.telemetry.example"), signals: .init()).recommendation == .deny)
        let allowed = ConnectionAdvisor(rules: past(.allow, domain: "slack.com", times: 3))
        let advice = allowed.advise(Fx.req(host: "files.slack.com"), signals: .init())
        #expect(advice.recommendation == .allow)
        #expect(advice.reasons.contains { $0.contains("slack.com") })
    }

    @Test func confidenceGrowsWithEvidenceAndStaysBounded() {
        let one = ConnectionAdvisor(rules: past(.deny, domain: "x.example", times: 2)).advise(Fx.req(host: "a.x.example"), signals: .init())
        let many = ConnectionAdvisor(rules: past(.deny, domain: "x.example", times: 12))
            .advise(Fx.req(host: "a.x.example"), signals: .init(threat: .malicious))
        #expect(many.confidence > one.confidence)
        #expect(many.confidence <= 1 && one.confidence >= 0)
    }

    @Test func reasonsHaveNoBannedPunctuation() {
        let advice = ConnectionAdvisor(rules: past(.deny, domain: "x.example", times: 3))
            .advise(Fx.req(host: "a.x.example"), signals: .init(threat: .malicious, tracker: "Ads (Example)", looksGenerated: true, isSigned: false))
        let banned: Set<Character> = ["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"]
        #expect(!advice.reasons.joined().contains { banned.contains($0) })
    }
}

@Suite("Timed alert answers") struct TimedDecisionTests {
    private let alert = PendingAlert(app: Fx.slack, endpoint: Endpoint(host: "files.slack.com", ip: "203.0.113.9", port: 443, transport: .tcp))

    @Test func timedAnswersMakeRulesThatExpire() throws {
        let now = Fx.t0
        for (remember, seconds) in [(AlertDecision.Remember.minutes15, 900.0), (.hour, 3_600), (.day, 86_400)] {
            let rule = try #require(AlertDecision(action: .allow, remember: remember).makeRule(for: alert, groupID: Fx.group.id, now: now))
            #expect(rule.lifetime == .until(now.addingTimeInterval(seconds)))
            #expect(AlertDecision(action: .allow, remember: remember).summary(for: alert).contains(remember.title.lowercased()))
        }
        #expect(AlertDecision.Remember.allCases.map(\.title) == ["Once", "5 Minutes", "15 Minutes", "30 Minutes", "1 Hour", "24 Hours",
                                                                "1 Week", "Until Logout", "Until Restart", "Until Quit", "Forever"])
    }
}
