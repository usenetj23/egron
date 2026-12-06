import Foundation
import Testing
@testable import EgronCore

@Suite("Rule lifetimes") struct RuleLifetimeTests {
    private let now = Date(timeIntervalSince1970: 1_000_000)

    private func rule(_ remember: AlertDecision.Remember) -> Rule? {
        let alert = PendingAlert(app: AppIdentity(name: "Chat", path: "/Applications/Chat.app", signing: CodeSigning(kind: .unsigned)),
                                 endpoint: Endpoint(host: "api.example.com", ip: "203.0.113.4", port: 443, transport: .tcp))
        return AlertDecision(action: .allow, remember: remember).makeRule(for: alert, groupID: UUID(), now: now)
    }

    @Test(arguments: [(AlertDecision.Remember.minutes5, 300.0), (.minutes15, 900), (.minutes30, 1_800), (.hour, 3_600),
                      (.day, 86_400), (.week, 604_800)])
    func aTimedAnswerExpires(remember: AlertDecision.Remember, seconds: Double) {
        let lifetime = rule(remember)?.lifetime
        #expect(lifetime == .until(now.addingTimeInterval(seconds)))
        #expect(lifetime?.isExpired(at: now.addingTimeInterval(seconds - 1)) == false)
        #expect(lifetime?.isExpired(at: now.addingTimeInterval(seconds)) == true)
    }

    @Test func theSessionAnswersLastAsLongAsTheyName() {
        #expect(rule(.untilLogout)?.lifetime == .untilLogout)
        #expect(rule(.untilRestart)?.lifetime == .untilRestart)
        #expect(rule(.untilQuit)?.lifetime == .untilQuit)
        #expect(rule(.once) == nil)
    }

    @Test func untilLogoutSurvivesEncoding() throws {
        let data = try JSONEncoder().encode(RuleLifetime.untilLogout)
        #expect(try JSONDecoder().decode(RuleLifetime.self, from: data) == .untilLogout)
    }

    @Test func settingsSavedByOlderVersionsStillDecode() throws {
        for (raw, remember) in [("minutes15", AlertDecision.Remember.minutes15), ("hour", .hour), ("day", .day), ("forever", .forever)] {
            let settings = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"defaultAlertRemember":"\#(raw)"}"#.utf8))
            #expect(settings.defaultAlertRemember == remember)
        }
    }

    @Test func timeLeftIsRoundedUp() {
        func left(_ seconds: Double) -> String? { RuleLifetime.until(now.addingTimeInterval(seconds)).timeLeft(at: now) }
        #expect(left(1) == "1 min left")
        #expect(left(299) == "5 min left")
        #expect(left(3_600) == "1 h left")
        #expect(left(3_601) == "2 h left")
        #expect(left(604_800) == "7 days left")
        #expect(left(0) == nil)
        #expect(RuleLifetime.forever.timeLeft(at: now) == nil)
    }
}
