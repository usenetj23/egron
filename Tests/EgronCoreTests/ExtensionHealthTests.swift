import Foundation
import Testing
@testable import EgronCore

@Suite("Extension health") struct ExtensionHealthTests {
    private let rules = Data("rules v1".utf8)
    private let t0 = Fx.t0

    @Test func isNotConnectedUntilTheExtensionAnswers() {
        #expect(ConfigurationWatch().health.state(now: t0) == .notConnected)
    }

    @Test func isInSyncWhenTheExtensionHoldsWhatWasSent() {
        var watch = ConfigurationWatch()
        watch.sent(rules, at: t0)
        let resend = watch.heard(digest: ConfigurationWatch.digest(of: rules), at: t0.addingTimeInterval(30))
        #expect(!resend)
        #expect(watch.health.state(now: t0.addingTimeInterval(31)) == .inSync)
    }

    @Test func asksForAResendWhenTheRulesDrift() {
        var watch = ConfigurationWatch()
        watch.sent(rules, at: t0)
        let early = watch.heard(digest: "", at: t0.addingTimeInterval(2))
        #expect(!early, "the update may still be on its way")
        let late = watch.heard(digest: "", at: t0.addingTimeInterval(30))
        #expect(late)
        #expect(watch.health.state(now: t0.addingTimeInterval(30)) == .drifted)
        #expect(watch.health.resyncs == 1)
    }

    @Test func goesSilentWithoutAnswersAndForgetsALostConnection() {
        var watch = ConfigurationWatch()
        watch.sent(rules, at: t0)
        _ = watch.heard(digest: ConfigurationWatch.digest(of: rules), at: t0)
        #expect(watch.health.state(now: t0.addingTimeInterval(ExtensionHealth.silentAfter + 1)) == .silent)
        watch.lost()
        #expect(watch.health.state(now: t0) == .notConnected)
    }

    @Test func digestIsStable() {
        #expect(ConfigurationWatch.digest(of: Data("a".utf8)) == "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")
    }
}
