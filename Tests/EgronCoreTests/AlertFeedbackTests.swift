import Foundation
import Testing
@testable import EgronCore

@Suite("Alert feedback")
struct AlertFeedbackTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func alert(_ kind: SecurityAlertKind, _ entity: String, at date: Date) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: .warning, message: "test", entity: entity,
                      appNames: [], occurredAt: date)
    }

    @Test("Marks accumulate per kind+entity and suppress on the third mark")
    func suppressionThreshold() {
        var ledger = AlertFeedbackLedger()
        let a = alert(.connectionBurst, "example.com", at: now)
        #expect(ledger.mark(a, at: now).count == 1)
        #expect(!ledger.isSuppressed(kind: .connectionBurst, entity: "example.com"))
        ledger.mark(a, at: now.addingTimeInterval(60))
        #expect(!ledger.isSuppressed(kind: .connectionBurst, entity: "example.com"))
        ledger.mark(a, at: now.addingTimeInterval(120))
        #expect(ledger.isSuppressed(kind: .connectionBurst, entity: "example.com"))
        #expect(ledger.count(kind: "connectionBurst", entity: "example.com") == 3)
        // A different entity is untouched by marks on another pair.
        #expect(!ledger.isSuppressed(kind: .connectionBurst, entity: "other.com"))
    }

    @Test("Unmark and clear restore the feed")
    func unmark() {
        var ledger = AlertFeedbackLedger()
        let a = alert(.exfiltrationBurst, "1.2.3.4", at: now)
        for i in 0..<3 { ledger.mark(a, at: now.addingTimeInterval(Double(i))) }
        #expect(ledger.isSuppressed(kind: .exfiltrationBurst, entity: "1.2.3.4"))
        ledger.unmark(a)
        #expect(!ledger.isSuppressed(kind: .exfiltrationBurst, entity: "1.2.3.4"))
        ledger = AlertFeedbackLedger()
        #expect(ledger.marks.isEmpty)
    }

    @Test("Stale marks are pruned, fresh ones survive")
    func prune() {
        var ledger = AlertFeedbackLedger()
        let stale = alert(.portScan, "scan.example", at: now.addingTimeInterval(-40 * 86_400))
        ledger.mark(stale, at: now.addingTimeInterval(-40 * 86_400))
        let fresh = alert(.portScan, "fresh.example", at: now)
        ledger.mark(fresh, at: now)
        let dropped = ledger.prune(before: now.addingTimeInterval(-AlertFeedbackLedger.markLifetime))
        #expect(dropped == 1)
        #expect(ledger.marks.count == 1)
        #expect(!ledger.isSuppressed(kind: .portScan, entity: "scan.example"))
    }

    @Test("Ledger round-trips and decodes tolerantly")
    func codable() throws {
        var ledger = AlertFeedbackLedger()
        ledger.mark(alert(.volumeDeviation, "app:Safari", at: now), at: now)
        let back = try JSONDecoder().decode(AlertFeedbackLedger.self, from: JSONEncoder().encode(ledger))
        #expect(back.version == AlertFeedbackLedger.currentVersion)
        #expect(back.count(kind: "volumeDeviation", entity: "app:Safari") == 1)
        // Pre-version ledgers and empty payloads decode to defaults.
        let empty = try JSONDecoder().decode(AlertFeedbackLedger.self, from: Data("{}".utf8))
        #expect(empty.version == AlertFeedbackLedger.currentVersion)
        #expect(empty.marks.isEmpty)
    }

    @Test("Fatigue analysis counts kinds and hourly percentiles")
    func fatigue() {
        var alerts: [SecurityAlert] = []
        // 30 port-scan alerts clustered in the window, plus a handful of others.
        for i in 0..<30 {
            alerts.append(alert(.portScan, "host\(i).example", at: now.addingTimeInterval(-Double(i) * 60)))
        }
        for i in 0..<3 {
            alerts.append(alert(.threatHit, "bad\(i).example", at: now.addingTimeInterval(-Double(i) * 3_600)))
        }
        // Older than the window: ignored.
        alerts.append(alert(.portScan, "stale.example", at: now.addingTimeInterval(-2 * 86_400)))
        let fatigue = AlertFatigue.analyze(alerts: alerts, now: now)
        #expect(fatigue.total == 33)
        #expect(fatigue.perKind.first?.rawValue == SecurityAlertKind.portScan.rawValue)
        #expect(fatigue.perKind.first?.count == 30)
        #expect(fatigue.fatiguedKinds.contains { $0.rawValue == SecurityAlertKind.portScan.rawValue })
        #expect(!fatigue.fatiguedKinds.contains { $0.rawValue == SecurityAlertKind.threatHit.rawValue })
        #expect(fatigue.medianPerHour >= 0)
        #expect(fatigue.p90PerHour >= fatigue.medianPerHour)
    }

    @Test("Per-hour buckets are whole hours of the window")
    func fatigueHourBuckets() {
        // One finding in each hour of a two-hour window: median and p90 are both one per hour.
        let first = alert(.newHost, "a.example", at: now.addingTimeInterval(-1.4 * 3_600))
        let second = alert(.newHost, "b.example", at: now.addingTimeInterval(-0.2 * 3_600))
        let fatigue = AlertFatigue.analyze(alerts: [first, second], now: now, window: 2 * 3_600)
        #expect(fatigue.medianPerHour == 1)
        #expect(fatigue.p90PerHour == 1)
    }

    @Test("Fatigue snapshots compare by value, so an unchanged one need not be republished")
    func fatigueEquality() {
        let a = alert(.newHost, "a.example", at: now.addingTimeInterval(-600))
        #expect(AlertFatigue.analyze(alerts: [a], now: now) == AlertFatigue.analyze(alerts: [a], now: now))
        #expect(AlertFatigue.analyze(alerts: [a], now: now) != AlertFatigue.analyze(alerts: [], now: now))
    }

    @Test("An empty feed reads as quiet, not as an error")
    func emptyFatigue() {
        let fatigue = AlertFatigue.analyze(alerts: [], now: now)
        #expect(fatigue.total == 0)
        #expect(fatigue.medianPerHour == 0)
        #expect(fatigue.p90PerHour == 0)
        #expect(fatigue.fatiguedKinds.isEmpty)
    }
}