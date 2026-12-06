import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("False-positive feedback in the model") struct AlertFeedbackModelTests {
    private static let scanner = "198.51.100.7"

    private func scanModel() -> AppModel {
        let m = AppModel.preview
        m.settings.attackPatternAutoBlockEnabled = true
        for port in UInt16(1)...UInt16(14) {
            m.handle(.opened(T.flow(T.browser, host: "scanner.example", ip: Self.scanner, port: port)))
        }
        m.refreshConnections()
        return m
    }

    private var scanAlert: SecurityAlert {
        SecurityAlert(kind: .portScan, severity: .warning, message: "scan", entity: Self.scanner,
                      appNames: [], occurredAt: Date())
    }

    @Test func confirmedScanIsAutoBlocked() {
        let m = scanModel()
        m.refreshSecurityIntelligence(now: Date())
        #expect(m.securityAlerts.contains { $0.kind == .portScan })
        #expect(m.rules.contains { $0.name.hasPrefix("Auto-block \(Self.scanner)") })
    }

    @Test func suppressedPairIsNeitherShownNorAutoBlocked() {
        let m = scanModel()
        for _ in 0..<AlertFeedbackLedger.suppressAfter { m.alertFeedback.mark(scanAlert, at: Date()) }
        m.refreshSecurityIntelligence(now: Date())
        #expect(!m.securityAlerts.contains { $0.kind == .portScan })
        #expect(!m.rules.contains { $0.name.hasPrefix("Auto-block \(Self.scanner)") })
    }

    @Test func marksAccumulateUntilSuppressedAndCanBeRemoved() {
        let m = scanModel()
        for expected in 1...AlertFeedbackLedger.suppressAfter {
            m.markSecurityAlertSafe(scanAlert)
            #expect(m.alertFeedback.count(kind: .portScan, entity: Self.scanner) == expected)
        }
        #expect(m.alertFeedback.isSuppressed(kind: .portScan, entity: Self.scanner))
        m.unmarkSecurityAlert(kind: SecurityAlertKind.portScan.rawValue, entity: Self.scanner)
        #expect(m.alertFeedback.count(kind: .portScan, entity: Self.scanner) == 0)
    }
}
