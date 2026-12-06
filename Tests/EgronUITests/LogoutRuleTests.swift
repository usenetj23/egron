import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Until Logout rules") struct LogoutRuleTests {
    private let boot = Date(timeIntervalSince1970: 1_000_000)

    /// Launches with a stored "until logout" rule and says whether it survived.
    private func survives(savedSession: Int, session: Int?, rebooted: Bool = false) async throws -> Bool {
        let store = try Store(location: .memory)
        let group = RuleGroup(name: "My Rules")
        let rule = Rule(action: .allow, condition: RuleCondition(server: .domain("example.com")), lifetime: .untilLogout, groupID: group.id)
        try await store.save(groups: [group])
        try await store.save(rules: [rule])
        try await store.setSetting(StoreKey.loginSession, String(savedSession))
        try await store.setSetting(StoreKey.bootTime, String(Int(boot.timeIntervalSince1970) - (rebooted ? 3_600 : 0)))
        let model = AppModel(store: store)
        let boot = boot
        model.systemBoot = { boot }
        model.loginSession = { session }
        await model.start()
        let kept = model.rule(id: rule.id) != nil
        await model.stop()
        return kept
    }

    @Test func staysWithinTheSameLogin() async throws {
        #expect(try await survives(savedSession: 7, session: 7))
    }

    @Test func endsWithTheNextLogin() async throws {
        #expect(try await !survives(savedSession: 7, session: 8))
    }

    @Test func endsWithARestartEvenWhenTheSessionNumberRepeats() async throws {
        #expect(try await !survives(savedSession: 7, session: 7, rebooted: true))
    }

    @Test func isKeptWhenTheSessionCannotBeRead() async throws {
        #expect(try await survives(savedSession: 7, session: nil))
    }

    @Test func thisProcessHasALoginSession() {
        #expect(LoginSession.id() != nil)
    }
}
