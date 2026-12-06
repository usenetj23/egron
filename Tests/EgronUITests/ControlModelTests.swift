import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Command line and managed policy") struct ControlModelTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        return m
    }

    @Test func blockAddsAnExpiringRuleAwaitingReview() async throws {
        let m = try model()
        let response = await m.handleControl(ControlRequest(command: .block, target: "ads.example", ttl: 3_600))
        #expect(response.ok)
        let rule = try #require(m.rules.first)
        #expect(rule.action == .deny && rule.isUnapproved)
        guard case .until(let end) = rule.lifetime else { Issue.record("not timed"); return }
        #expect(abs(end.timeIntervalSinceNow - 3_600) < 60)
    }

    @Test func refusesAForgedBlockAndReadsTheRest() async throws {
        let m = try model()
        #expect(await m.handleControl(ControlRequest(command: .block, target: "ads.example")).ok == false)
        #expect(await m.handleControl(ControlRequest(command: .block, target: "x y", ttl: 60)).ok == false)
        #expect(await m.handleControl(ControlRequest(command: .block, target: "a.example", ttl: ControlRequest.maximumTTL + 1)).ok == false)
        #expect(m.rules.isEmpty)
        #expect(await m.handleControl(ControlRequest(command: .status)).output.contains("mode:"))
        #expect(await m.handleControl(ControlRequest(command: .rulesExport)).ok)
        #expect(await m.handleControl(ControlRequest(command: .verifyAudit)).ok == false, "no audit log in this model")
    }

    @Test func applyingAPolicyOnlyTightens() async throws {
        let m = try model()
        m.setMode(.silentDeny)
        m.updateSettings(by: .user) { $0.dnsBlockedSuffixes = ["old.example"] }
        let report = await m.applyPolicy(ManagementPolicy(defaultMode: .silentAllow, lockdownOnCritical: false,
                                                          dnsBlockedSuffixes: ["old.example", "new.example"]))
        #expect(m.mode == .silentDeny, "never loosens the mode")
        #expect(m.settings.dnsBlockedSuffixes == ["old.example", "new.example"])
        #expect(report.contains { $0.contains("mode") })
    }
}
