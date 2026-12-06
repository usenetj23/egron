import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Diagnostics") struct DiagnosticsModelTests {
    @Test func theTestPromptCreatesNoRuleAndRecordsTheAnswer() async throws {
        let m = AppModel(store: try Store(location: .memory), alertQueue: AlertQueue())
        m.groups = [RuleGroup(name: "My Rules")]
        m.showTestAlert()
        let alert = try #require(m.pendingAlerts.first)
        await m.resolveAlert(alert, decision: AlertDecision(action: .deny))
        #expect(m.rules.isEmpty)
        #expect(m.pendingAlerts.isEmpty)
        #expect(m.diagnostics[.prompt]?.passed == true)

        m.showTestAlert()
        await m.resolveAllAlerts(decision: AlertDecision(action: .allow))
        #expect(m.rules.isEmpty && m.pendingAlerts.isEmpty)
    }

    @Test func runsEveryAutomaticCheckAndSaysWhatIsMissing() async throws {
        let m = AppModel(store: try Store(location: .memory))
        await m.runDiagnostics(reachesNetwork: false)
        for check in DiagnosticCheck.allCases where check != .prompt && check != .systemDNS {
            #expect(m.diagnostics[check] != nil, "\(check)")
        }
        #expect(m.diagnostics[.filter]?.passed == false, "no filter extension in tests")
        #expect(m.diagnostics[.audit]?.passed == false)
    }
}
