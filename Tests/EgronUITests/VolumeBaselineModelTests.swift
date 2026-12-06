import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("Volume baselines in the model") struct VolumeBaselineModelTests {
    private let step = TrafficResolution.minute.rawValue

    private func spikeModel(now: Date) -> AppModel {
        let m = AppModel.preview
        let completed = TrafficLedger.bucketStart(now, .minute) - step
        m.volumeBaselines[T.slack.id] = TrafficBaseline(mean: 1_000, spread: 10_000, samples: 50, peak: 2_000)
        m.baselineLastBucket = completed - step
        var ledger = m.ledger
        ledger.record(app: T.slack, at: Date(timeIntervalSince1970: TimeInterval(completed + 5)), bytesIn: 50_000_000)
        m.ledger = ledger
        return m
    }

    @Test func deviationStaysInTheFeedAfterLaterPasses() {
        let now = Date()
        let m = spikeModel(now: now)
        m.refreshSecurityIntelligence(now: now)
        let alert = m.securityAlerts.first { $0.kind == .volumeDeviation }
        #expect(alert != nil)
        #expect(alert?.message.contains("σ above") == true)
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(1))
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(120))
        #expect(m.securityAlerts.filter { $0.kind == .volumeDeviation }.count == 1)
    }

    @Test func ignoredKindHidesTheKeptDeviation() {
        let now = Date()
        let m = spikeModel(now: now)
        m.refreshSecurityIntelligence(now: now)
        m.settings.alertsIgnoredKinds = [SecurityAlertKind.volumeDeviation.rawValue]
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(1))
        #expect(!m.securityAlerts.contains { $0.kind == .volumeDeviation })
    }

    @Test func catchUpFoldsAtMostFifteenMinutes() {
        let now = Date()
        let m = AppModel.preview
        m.volumeBaselines[T.slack.id] = TrafficBaseline(mean: 1_000, spread: 0, samples: 0)
        m.baselineLastBucket = TrafficLedger.bucketStart(now, .minute) - 3_600
        _ = m.updateVolumeBaselines(now: now)
        #expect(m.volumeBaselines[T.slack.id]?.samples == AppModel.volumeCatchUpBuckets)
        #expect(AppModel.volumeCatchUpBuckets == 15)
    }

    @Test func idleBaselinesArePruned() {
        let now = Date()
        let m = AppModel.preview
        m.volumeBaselines["idle"] = TrafficBaseline(mean: 0.5, spread: 0, samples: 500)
        m.volumeBaselines[T.slack.id] = TrafficBaseline(mean: 1_000_000, spread: 0, samples: 500)
        m.baselineLastBucket = TrafficLedger.bucketStart(now, .minute) - 2 * step
        _ = m.updateVolumeBaselines(now: now)
        #expect(m.volumeBaselines["idle"] == nil)
        #expect(m.volumeBaselines[T.slack.id] != nil)
    }
}
