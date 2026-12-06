import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Detection policies") struct DetectionPolicyModelTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        return m
    }

    private func finding(_ kind: SecurityAlertKind, _ entity: String, _ severity: AlertSeverity = .warning) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: severity, message: "m", entity: entity, appNames: ["App"], occurredAt: now)
    }

    @Test func aPriorityReplacesTheDetectorsSeverity() throws {
        let m = try model()
        m.setDetectionPolicy(.init(priority: .critical), for: .beacon)
        let out = m.applyDetectionPriorities([finding(.beacon, "a.example"), finding(.dga, "b.example")])
        #expect(out.map(\.severity) == [.critical, .warning])
    }

    @Test func blockingDeniesExactlyTheHostOnceAndAsUnapproved() throws {
        let m = try model()
        m.setDetectionPolicy(.init(block: .day), for: .beacon)
        m.reactToFindings([finding(.beacon, "c2.bad.example")], now: now)
        let rule = try #require(m.rules.first)
        #expect(rule.action == .deny && rule.condition.server == .host("c2.bad.example") && rule.isUnapproved)
        #expect(rule.lifetime == .until(now.addingTimeInterval(86_400)))
        m.deleteRule(rule.id)
        m.reactToFindings([finding(.beacon, "c2.bad.example")], now: now.addingTimeInterval(60))
        #expect(m.rules.isEmpty, "a rule the user removed does not come back for the same finding")
    }

    @Test(arguments: ["192.168.1.1", "127.0.0.1", "printer.local", "router", "app:thing", "/Users/x/file"])
    func neverBlocksTheLocalNetworkOrThingsThatAreNotHosts(_ entity: String) throws {
        let m = try model()
        m.setDetectionPolicy(.init(block: .forever), for: .beacon)
        m.reactToFindings([finding(.beacon, entity)], now: now)
        #expect(m.rules.isEmpty)
    }

    @Test func aKindAboutAProcessNeverBlocks() throws {
        let m = try model()
        m.setDetectionPolicy(.init(block: .forever), for: .shadowAI)
        m.reactToFindings([finding(.shadowAI, "api.example.com")], now: now)
        #expect(m.rules.isEmpty)
    }

    @Test func turningADetectionOffIgnoresItsKind() throws {
        let m = try model()
        m.setDetectionEnabled(.dga, false)
        #expect(!m.isDetectionEnabled(.dga) && m.settings.alertsIgnoredKinds == ["dga"])
        m.setDetectionEnabled(.dga, true)
        #expect(m.isDetectionEnabled(.dga))
    }

    @Test func policiesSurviveARestart() async throws {
        let store = try Store(location: .memory)
        let m = AppModel(store: store)
        m.setDetectionPolicy(.init(priority: .info, block: .day, notify: true, webhook: true), for: .dga)
        await m.flushPersistence()
        let raw = try #require(try await store.setting(StoreKey.detectionPolicies))
        let back = try JSONDecoder().decode([String: DetectionPolicy].self, from: Data(raw.utf8))
        #expect(back["dga"] == DetectionPolicy(priority: .info, block: .day, notify: true, webhook: true))
        m.setDetectionPolicy(DetectionPolicy(), for: .dga)
        #expect(m.detectionPolicies.isEmpty)
    }
}
