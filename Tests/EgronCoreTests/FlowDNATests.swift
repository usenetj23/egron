import Foundation
import Testing
@testable import EgronCore

/// Flow DNA (Wiretap `flowdna.py`) ported to Egron's aggregate flow model.
///
/// All Dates are fixed: the detector must be reproducible, and "did drift fire"
/// is a claim we want to be able to re-run.

private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

private func app(_ name: String, path: String? = nil) -> AppIdentity {
    AppIdentity(name: name, path: path ?? "/Applications/\(name).app/Contents/MacOS/\(name)",
                signing: CodeSigning(kind: .unsigned))
}

private let allow = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")

private func flow(_ application: AppIdentity, host: String, count: Int, sent: UInt64, received: UInt64,
                  first: Date, last: Date, ip: String = "203.0.113.7") -> Connection {
    Connection(app: application, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp),
               bytesSent: sent, bytesReceived: received, connectionCount: count,
               firstSeen: first, lastSeen: last, verdict: allow)
}

/// A browsing-shaped process: 12 destinations, 4 flows each, downloads dominate.
private func browsing(_ application: AppIdentity) -> [Connection] {
    (0..<12).map { i in
        flow(application, host: "site\(i).example", count: 4, sent: 400, received: 4_000,
             first: t0, last: t0.addingTimeInterval(300), ip: "198.51.100.\(i)")
    }
}

/// One destination, huge uploads: the exfil metabolism.
private func exfil(_ application: AppIdentity, host: String = "dropbucket.example", at offset: TimeInterval = 0) -> Connection {
    flow(application, host: host, count: 30, sent: 30_000_000, received: 3_000,
         first: t0.addingTimeInterval(offset), last: t0.addingTimeInterval(offset + 3_000),
         ip: "192.0.2.88")
}

@Suite("FlowDNA drift")
struct FlowDNATests {
    // MARK: - Profile

    @Test("profile(for:) computes flows, ratio, entropy and rhythm from aggregates")
    func profileFromAggregates() throws {
        let profile = FlowDNA.profile(for: [
            flow(app("Testbed"), host: "a.example", count: 3, sent: 300, received: 300, first: t0, last: t0.addingTimeInterval(20)),
            flow(app("Testbed"), host: "b.example", count: 1, sent: 100, received: 0, first: t0, last: t0),
        ])
        #expect(profile.flows == 4)
        // Two flows of 200 B, one of 100 B: aggregates only give the per-connection mean.
        #expect(profile.meanFlowBytes == 150)
        #expect(abs(profile.outInRatio - 4.0 / 3.0) < 1e-9)
        #expect(abs(profile.logOutInRatio - log10(4.0 / 3.0)) < 1e-9)
        // 3/4 vs 1/4 of the flows: H = 0.811 bits.
        #expect(abs(profile.destEntropy - 0.8112781) < 1e-5)
        // One gap sample only, so the CV is undefined and reads 0 (Wiretap parity).
        #expect(profile.rhythmCV == 0)
        #expect(profile.bytesOut == 400 && profile.bytesIn == 300)
    }

    @Test("coefficient of variation matches Wiretap's _cv")
    func coefficientOfVariation() {
        #expect(FlowMetabolism.coefficientOfVariation([5]) == 0)          // < 2 samples
        #expect(FlowMetabolism.coefficientOfVariation([0, 0]) == 0)       // mean 0
        #expect(FlowMetabolism.coefficientOfVariation([10, 10, 10]) == 0) // clockwork
        // [2, 4]: mean 3, population σ = 1 → cv 0.3333
        #expect(abs(FlowMetabolism.coefficientOfVariation([2, 4]) - 1.0 / 3.0) < 1e-9)
    }

    // MARK: - Learning

    @Test("Nothing is scored before the 30-flow floor; learning is silent")
    func learnsSilently() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        let snapshot = [flow(firefox, host: "one.example", count: 10, sent: 100, received: 900,
                             first: t0, last: t0.addingTimeInterval(100))]
        #expect(store.observe(snapshot, now: t0).isEmpty)
        #expect(store.baseline(for: "Firefox") == nil)
        #expect(store.status.learning == 1 && store.status.baselined == 0)

        // Crossing the floor baselines the process and still emits nothing:
        // Wiretap's "learning is not evidence".
        #expect(store.observe(browsing(firefox) + snapshot, now: t0.addingTimeInterval(600)).isEmpty)
        let baseline = store.baseline(for: "firefox")
        #expect(baseline?.flows == 58)   // 48 learned + 10 already seen
        #expect(store.status.baselined == 1)
    }

    // MARK: - Drift

    @Test("Browsing → single funnelled upload drifts three features and fires")
    func funnellingUploadFires() throws {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        #expect(store.observe(browsing(firefox), now: t0).isEmpty)

        let results = store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_600))
        let result = try #require(results.first)
        #expect(results.count == 1)
        #expect(result.process == "Firefox")
        #expect(result.driftedFeatureCount == 3)
        #expect(abs(result.score - 0.75) < 1e-12)
        #expect(result.reasons.contains { $0.hasPrefix("mean burst size shifted") })
        #expect(result.reasons.contains { $0.hasPrefix("out:in ratio inverted") })
        #expect(result.reasons.contains { $0.hasPrefix("destinations funneled") })
        // The rhythm feature is not scored against an unmeasurable baseline.
        #expect(!result.reasons.contains { $0.hasPrefix("rhythm changed") })
        #expect(result.message.contains("changed its network metabolism"))
        #expect(result.message.contains("Re-baseline to dismiss"))
        #expect(result.suggestedSeverity == .warning)
    }

    @Test("One drifted feature stays under Wiretap's two-feature threshold")
    func singleFeatureDoesNotFire() {
        let store = FlowDNAStore()
        let backup = app("BackupAgent")
        #expect(store.observe(browsing(backup), now: t0).isEmpty)
        // A second set of 12 destinations at 10x the volume, same out:in ratio
        // and the same rhythm: only the burst size moves, which is what watching
        // a video or taking a backup looks like.
        let bigger = (0..<12).map { i in
            flow(backup, host: "bulk\(i).example", count: 4, sent: 4_000, received: 40_000,
                 first: t0.addingTimeInterval(600), last: t0.addingTimeInterval(900), ip: "192.0.2.\(i)")
        }
        let results = store.observe(browsing(backup) + bigger, now: t0.addingTimeInterval(3_600))
        #expect(results.isEmpty)
    }

    @Test("Rhythm collapse is scored when the baseline rhythm was measurable")
    func rhythmCollapseScores() throws {
        let store = FlowDNAStore()
        let mail = app("Mail")
        // Baseline: uneven gaps (20 s and 200 s means alternating) → cv ≈ 0.82.
        let baseline = (0..<12).map { i -> Connection in
            let span: TimeInterval = i.isMultiple(of: 2) ? 60 : 600
            return flow(mail, host: "mx\(i).example", count: 4, sent: 400, received: 4_000,
                        first: t0, last: t0.addingTimeInterval(span), ip: "198.51.100.\(i)")
        }
        #expect(store.observe(baseline, now: t0).isEmpty)
        let learned = try #require(store.baseline(for: "Mail"))
        #expect(learned.rhythmCV > FlowDNAStore.rhythmTrustFloor)

        // Live: 12 fresh hosts, all with the same gap (cv 0) and an inverted
        // out:in ratio. Two features: rhythm + ratio, and the reason says so.
        let steady = (0..<12).map { i in
            flow(mail, host: "outbound\(i).example", count: 4, sent: 4_000, received: 400,
                 first: t0.addingTimeInterval(600), last: t0.addingTimeInterval(780), ip: "192.0.2.\(i)")
        }
        let results = store.observe(baseline + steady, now: t0.addingTimeInterval(3_600))
        let result = try #require(results.first)
        #expect(result.reasons.contains { $0.hasPrefix("rhythm changed") })
        #expect(result.reasons.contains { $0.hasPrefix("out:in ratio inverted") })
        #expect(result.driftedFeatureCount == 2)
    }

    // MARK: - Lifecycle

    @Test("Cooldown suppresses the next window, then drift can fire again")
    func cooldownPerProcess() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        _ = store.observe(browsing(firefox), now: t0)
        #expect(store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_600)).count == 1)
        // Same snapshot: no new traffic, nothing to score.
        #expect(store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_700)).isEmpty)
        // Inside the 2 h cooldown, a second drifting window is silenced.
        let inside = store.observe(browsing(firefox) + [exfil(firefox, host: "drop2.example", at: 7_000)],
                                   now: t0.addingTimeInterval(4_000))
        #expect(inside.isEmpty)
        // After it, the same drift reports again.
        let later = store.observe(browsing(firefox) + [exfil(firefox, host: "drop3.example", at: 20_000)],
                                  now: t0.addingTimeInterval(3_600 + 7_201))
        #expect(later.count == 1)
    }

    @Test("Dismiss silences a process; re-baseline clears it and moves the baseline")
    func dismissAndRebaseline() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        _ = store.observe(browsing(firefox), now: t0)
        store.dismiss(process: "FIREfox")            // matching is case-insensitive
        #expect(store.isDismissed(process: "firefox"))
        #expect(store.observe(browsing(firefox) + [exfil(firefox)], now: t0.addingTimeInterval(3_600)).isEmpty)

        #expect(store.rebaseline(process: "firefox"))
        #expect(!store.isDismissed(process: "firefox"))
        let moved = store.baseline(for: "firefox")
        #expect((moved?.flows ?? 0) >= 48)
        #expect(store.rebaseline(process: "never seen") == false)

        // A re-baselined process can still report fresh drift.
        let results = store.observe(browsing(firefox) + [exfil(firefox, host: "drop2.example", at: 9_000)],
                                    now: t0.addingTimeInterval(3_600))
        #expect(results.count == 1)
    }

    @Test("reset(process:) forgets the process entirely")
    func resetProcess() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        _ = store.observe(browsing(firefox), now: t0)
        #expect(store.baseline(for: "Firefox") != nil)
        store.reset(process: "Firefox")
        #expect(store.baseline(for: "Firefox") == nil)
        #expect(store.status.baselined == 0 && store.status.learning == 0)
    }

    @Test("A rolling 24 h window that shrinks does not corrupt the metabolism")
    func rollingWindowRegression() {
        let store = FlowDNAStore()
        let firefox = app("Firefox")
        let full = browsing(firefox)
        _ = store.observe(full, now: t0)
        // Same hosts, counts and byte totals aged downward — a record losing
        // flows to the window edge must feed no delta rather than a negative one.
        let aged = full.map { c in
            flow(firefox, host: c.endpoint.host ?? "", count: 1, sent: 0, received: 0,
                 first: c.firstSeen, last: c.lastSeen, ip: c.endpoint.ip)
        }
        #expect(store.observe(aged, now: t0.addingTimeInterval(300)).isEmpty)
        // Still learning-safe: drift on top of the re-seeded cursor behaves.
        let results = store.observe(aged + [exfil(firefox)], now: t0.addingTimeInterval(3_600))
        #expect(results.count == 1)
    }

    @Test("Two processes drift independently and report in a stable order")
    func perProcessIndependence() throws {
        let store = FlowDNAStore()
        let a = app("Alpha"), b = app("Beta")
        _ = store.observe(browsing(a) + browsing(b), now: t0)
        let results = store.observe(browsing(a) + browsing(b) + [exfil(a), exfil(b, host: "other.example", at: 6_000)],
                                    now: t0.addingTimeInterval(3_600))
        #expect(results.map(\.process) == ["Alpha", "Beta"])
        #expect(results.allSatisfy { $0.driftedFeatureCount >= FlowDNAStore.defaultDriftThreshold })
        // Alpha's drift must not have pulled Beta's baseline, or vice versa.
        #expect(store.baseline(for: "Alpha")?.flows == 48)
        #expect(store.baseline(for: "Beta")?.destEntropy == store.baseline(for: "Alpha")?.destEntropy)
    }

    @Test("Pure drift scoring is a function of two profiles")
    func pureDriftScoring() {
        let baseline = FlowDNA(meanFlowBytes: 1_000, rhythmCV: 0.5, outInRatio: 0.1, logOutInRatio: -1,
                               destEntropy: 3.5, flows: 40)
        let calm = FlowDNA(meanFlowBytes: 1_200, rhythmCV: 0.5, outInRatio: 0.12, logOutInRatio: -0.92,
                           destEntropy: 3.4, flows: 40)
        let calmResult = FlowDNAStore.drift(baseline: baseline, live: calm, process: "Quiet", at: t0)
        #expect(calmResult.reasons.isEmpty && calmResult.score == 0)

        let wild = FlowDNA(meanFlowBytes: 90_000, rhythmCV: 0.02, outInRatio: 40, logOutInRatio: 1.6,
                           destEntropy: 0.4, flows: 40)
        let wildResult = FlowDNAStore.drift(baseline: baseline, live: wild, process: "Wild", at: t0)
        #expect(wildResult.driftedFeatureCount == 4)
        #expect(wildResult.score == 1.0)
        #expect(wildResult.reasons.contains { $0.contains("rhythm changed") })
    }
}
