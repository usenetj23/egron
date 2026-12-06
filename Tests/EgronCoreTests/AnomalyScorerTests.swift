import Foundation
import Testing
@testable import EgronCore

private func makeFlow(app: String = "Chrome", host: String, ip: String = "93.184.216.34",
                      port: UInt16 = 443, transport: TransportProtocol = .tcp,
                      sent: UInt64 = 1_000, received: UInt64 = 5_000, count: Int = 1,
                      first: Date, last: Date, denied: Bool = false) -> Connection {
    let endpoint = Endpoint(host: host, ip: ip, port: port, transport: transport)
    let appID = AppIdentity(name: app, path: "/Applications/\(app).app", signing: CodeSigning(kind: .unsigned))
    let verdict = denied
        ? Verdict(action: .deny, source: .incomingDefault, reason: "test")
        : Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
    return Connection(app: appID, endpoint: endpoint, bytesSent: sent, bytesReceived: received,
                      connectionCount: count, firstSeen: first, lastSeen: last, verdict: verdict)
}

@Suite("Anomaly scoring")
struct AnomalyScorerTests {
    let t = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("Flow features derive every dimension from the flow record")
    func featureExtraction() {
        let c = makeFlow(host: "x.example", sent: 900, received: 100, count: 5,
                         first: t, last: t.addingTimeInterval(60))
        let f = FlowFeatures.extract(from: c)
        #expect(f.uploadBytes == log1p(900))
        #expect(f.downloadBytes == log1p(100))
        #expect(f.connections == log1p(5))
        #expect(f.span == log1p(60))
        #expect(f.meanInterval == log1p(60.0 / 4.0))
        #expect(f.port == 443.0 / 65_535)
        #expect(f.bytesPerConnection == log1p(1000.0 / 5))
        #expect(abs(f.uploadShare - 0.9) < 1e-9)
        #expect(FlowFeatures.names.count == 8)
        #expect(f.vector.count == 8)
    }

    @Test("Population flags an extreme flow on the right feature and stays quiet on normal ones")
    func populationDeviation() {
        var vectors: [[Double]] = []
        for i in 0..<20 {
            vectors.append([Double(i) * 0.1, 5, 2, 1, 3, 0.006, 4, 0.3])
        }
        let pop = AnomalyPopulation(vectors: vectors)
        #expect(pop.worstDeviation(of: vectors[10]) == nil)
        let extreme = [50.0, 5, 2, 1, 3, 0.006, 4, 0.3]
        let dev = pop.worstDeviation(of: extreme)
        #expect(dev != nil)
        #expect(dev?.feature == 0)
        #expect(dev?.score ?? 0 > AnomalyPopulation.zThreshold)
    }

    @Test("Volume baseline is untrusted until minSamples minutes were observed")
    func baselineWarmup() {
        var b = TrafficBaseline()
        for _ in 0..<(TrafficBaseline.minSamples - 1) { b.observe(bytes: 1_000_000) }
        #expect(b.zScore(bytes: 10_000_000) == nil)
        b.observe(bytes: 1_000_000)
        #expect(b.samples == TrafficBaseline.minSamples)
        #expect(b.zScore(bytes: 1_000_000) != nil)
    }

    @Test("Volume baseline flags a spike far above the learned normal, never a collapse")
    func baselineSpike() {
        var b = TrafficBaseline()
        for _ in 0..<20 { b.observe(bytes: 1_000_000) }
        let z = b.zScore(bytes: 50_000_000)
        #expect(z != nil)
        #expect(z! >= TrafficBaseline.zLimit)
        let normal = b.zScore(bytes: 1_000_000)
        #expect(normal == nil || normal! < TrafficBaseline.zLimit)
        // Downward movement is never this detector's business.
        #expect(b.zScore(bytes: 100_000) == nil)
    }

    @Test("An app that never moved data has no baseline to exceed")
    func dormantBaselineStaysSilent() {
        var b = TrafficBaseline()
        for _ in 0..<(TrafficBaseline.minSamples + 5) { b.observe(bytes: 0) }
        #expect(b.samples == TrafficBaseline.minSamples + 5)
        #expect(b.zScore(bytes: 999_999_999) == nil)
    }

    @Test("VolumeBaselineState round-trips and decodes tolerantly")
    func baselineStateCodable() throws {
        let state = VolumeBaselineState(baselines: ["app1": TrafficBaseline(mean: 5, spread: 2, samples: 30)],
                                        lastBucket: 123)
        let back = try JSONDecoder().decode(VolumeBaselineState.self, from: JSONEncoder().encode(state))
        #expect(back.lastBucket == 123)
        #expect(back.baselines["app1"]?.mean == 5)
        #expect(back.baselines["app1"]?.samples == 30)
        let partial = try JSONDecoder().decode(VolumeBaselineState.self, from: Data(#"{"lastBucket":7}"#.utf8))
        #expect(partial.baselines.isEmpty)
        #expect(partial.lastBucket == 7)
        let partialBaseline = try JSONDecoder().decode(TrafficBaseline.self, from: Data(#"{"mean":9}"#.utf8))
        #expect(partialBaseline.mean == 9)
        #expect(partialBaseline.samples == 0)
    }

    @Test("The volume deviation kind carries honest metadata")
    func volumeDeviationKind() {
        let kind = SecurityAlertKind.volumeDeviation
        #expect(kind.title == "Volume deviation")
        #expect(kind.entityIsHost == false)
        #expect(kind.suggestedAction == .monitor)
        #expect(!kind.builtInExplanation.isEmpty)
    }

    @Test("The engine raises an ML anomaly for a flow that deviates from the machine's own pattern")
    func engineFlagsDeviantFlow() {
        var flows: [Connection] = []
        for i in 0..<45 {
            flows.append(makeFlow(app: "App\(i)", host: "normal\(i).example", sent: UInt64(900 + i * 10),
                                  received: 100, count: 1 + i % 3,
                                  first: t.addingTimeInterval(-3_600), last: t.addingTimeInterval(-60)))
        }
        let big = makeFlow(app: "Leaker", host: "big.example", sent: 500_000_000, received: 1_000, count: 500,
                           first: t.addingTimeInterval(-120), last: t)
        let alerts = SecurityAlertEngine.evaluate(connections: flows + [big], now: t)
        let ml = alerts.filter { $0.kind == .mlAnomaly }
        #expect(!ml.isEmpty)
        #expect(ml.contains { $0.entity == "big.example" })
    }

    @Test("Ledger accessors expose per-bucket cells for the volume baselines")
    func ledgerAccessors() {
        var ledger = TrafficLedger()
        let app = AppIdentity(name: "Safari", path: "/Applications/Safari.app", signing: CodeSigning(kind: .unsigned))
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "UTC")!
        let start = TrafficLedger.bucketStart(t, .minute, calendar: cal)
        ledger.record(app: app, at: t, bytesIn: 1_000, bytesOut: 2_000, connections: 3, calendar: cal)
        #expect(ledger.bucketApps(.minute, start: start) == [app.id])
        let c = ledger.cell(.minute, start: start, appID: app.id)
        #expect(c.bytesIn == 1_000)
        #expect(c.bytesOut == 2_000)
        #expect(c.connections == 3)
        // Missing buckets and apps read as zero-filled cells, never as crashes.
        #expect(ledger.cell(.minute, start: start + 60, appID: app.id) == TrafficLedger.Cell())
        #expect(ledger.bucketApps(.minute, start: start + 60).isEmpty)
        #expect(ledger.cell(.minute, start: start, appID: "nope") == TrafficLedger.Cell())
    }

    @Test("Geography alone does not make an ordinary flow an ML anomaly; a deviant one still is")
    func geoFloorKeepsOrdinaryFlowsQuiet() {
        func flow(_ host: String, ip: String, sent: UInt64, count: Int, country: String,
                  first: TimeInterval = -3_600, last: TimeInterval = -60) -> Connection {
            var c = makeFlow(app: host, host: host, ip: ip, sent: sent, received: 100, count: count,
                             first: t.addingTimeInterval(first), last: t.addingTimeInterval(last))
            c.endpoint.geo = GeoLocation(country: country, countryCode: country, latitude: 1, longitude: 1)
            return c
        }
        var flows: [Connection] = []
        for i in 0..<45 {
            flows.append(flow("normal\(i).example", ip: "203.0.113.\(i + 1)", sent: UInt64(900 + i * 10),
                              count: 1 + i % 3, country: "US"))
        }
        let ordinary = flow("ordinary.example", ip: "198.51.100.9", sent: 970, count: 2, country: "RU")
        let alerts = SecurityAlertEngine.evaluate(connections: flows + [ordinary], now: t)
        #expect(!alerts.contains { $0.kind == .mlAnomaly && $0.entity == "ordinary.example" })
        let deviant = flow("deviant.example", ip: "198.51.100.10", sent: 500_000_000, count: 500, country: "RU",
                           first: -120, last: 0)
        let flagged = SecurityAlertEngine.evaluate(connections: flows + [deviant], now: t)
        #expect(flagged.contains { $0.kind == .mlAnomaly && $0.entity == "deviant.example" })
    }

    @Test("A burst the app makes every few minutes becomes its normal")
    func periodicBurstBecomesNormal() {
        var b = TrafficBaseline()
        var deviations = 0
        for cycle in 0..<100 {
            for minute in 0..<10 {
                let v: Double = minute == 0 ? 1_000_000 : 0
                if cycle >= 10, b.deviation(bytes: v) != nil { deviations += 1 }
                b.observe(bytes: v)
            }
        }
        #expect(deviations == 0)
        // A burst far larger than anything the app made before still counts.
        #expect(b.deviation(bytes: 50_000_000) != nil)
    }

    @Test("A steady app's spike is a deviation; its usual minute is not")
    func steadyDeviation() throws {
        var b = TrafficBaseline()
        for _ in 0..<20 { b.observe(bytes: 1_000_000) }
        #expect(b.deviation(bytes: 50_000_000) != nil)
        #expect(b.deviation(bytes: 1_000_000) == nil)
        #expect(b.peak == 1_000_000)
        let old = try JSONDecoder().decode(TrafficBaseline.self, from: Data(#"{"mean":9,"samples":3}"#.utf8))
        #expect(old.peak == 0)
    }
}