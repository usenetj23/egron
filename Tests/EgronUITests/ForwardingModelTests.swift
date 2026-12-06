import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Forwarding and audit") struct ForwardingModelTests {
    private final class Sent: @unchecked Sendable { var messages: [String] = [] }

    private func finding(_ entity: String) -> SecurityAlert {
        SecurityAlert(kind: .beacon, severity: .warning, message: "m", entity: entity, appNames: [], occurredAt: Date())
    }

    @Test func forwardsEachFindingOnceAndOnlyWithAServer() throws {
        let m = AppModel(store: try Store(location: .memory))
        let sent = Sent()
        m.sendSyslog = { _, messages in sent.messages += messages }
        m.recordFindings([finding("a.example")], now: Date())
        #expect(sent.messages.isEmpty)

        m.updateSettings(by: .user) { $0.syslogTarget = "siem.example:1514" }
        m.recordFindings([finding("b.example")], now: Date())
        m.recordFindings([finding("b.example")], now: Date())
        #expect(sent.messages.count == 1)
    }

    @Test func auditsRuleChangesAndLockdownButNotTheStartingRules() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        m.auditLog = AuditLog(url: url)
        m.isLoaded = true
        m.auditRules()
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("x.example")), groupID: m.groups[0].id))
        m.setLockdown(true)
        m.deleteRule(m.rules[0].id)
        m.auditLog?.flush()
        let log = try String(contentsOf: url, encoding: .utf8)
        #expect(log.components(separatedBy: "rule added").count == 2)
        #expect(log.contains("lockdown on"))
        #expect(log.contains("rule removed"))
        #expect(m.auditLog?.verify() == .intact(entries: 3))
    }
}
