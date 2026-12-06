import Foundation
import Testing
@testable import EgronCore

/// PresenceGate (Wiretap `presence.py`): unattended-egress correlation against
/// idle windows the app layer records. All Dates are fixed.

private let p0 = Date(timeIntervalSince1970: 1_800_000_000)
private let day: TimeInterval = 86_400
private let allowVerdict = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")

private func pgApp(_ name: String) -> AppIdentity {
    AppIdentity(name: name, path: "/Applications/\(name).app/Contents/MacOS/\(name)",
                signing: CodeSigning(kind: .unsigned))
}

private func pgFlow(_ application: AppIdentity, host: String, sent: UInt64, seenAt: Date,
                    ip: String = "203.0.113.9", port: UInt16 = 443,
                    direction: TrafficDirection = .outgoing, onLocalSubnet: Bool? = nil) -> Connection {
    Connection(app: application,
               endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp, onLocalSubnet: onLocalSubnet),
               direction: direction, bytesSent: sent, bytesReceived: 500,
               firstSeen: seenAt.addingTimeInterval(-300), lastSeen: seenAt, verdict: allowVerdict)
}

@Suite("PresenceGate unattended egress")
struct PresenceGateTests {
    // MARK: - Presence classes (Wiretap thresholds)

    @Test("Idle time classifies at Wiretap's 30 s and 300 s lines")
    func presenceClasses() {
        #expect(PresenceGate.classify(idleSeconds: 4) == .interactive)
        #expect(PresenceGate.classify(idleSeconds: 29.9) == .interactive)
        #expect(PresenceGate.classify(idleSeconds: 30) == .ambient)
        #expect(PresenceGate.classify(idleSeconds: 299) == .ambient)
        #expect(PresenceGate.classify(idleSeconds: 300) == .unattended)
        #expect(PresenceGate.classify(idleSeconds: 40_000) == .unattended)
        // Undetectable idle is "unknown", never a guess (Wiretap's honesty).
        #expect(PresenceGate.classify(idleSeconds: nil) == .unknown)
        #expect(PresenceGate.classify(idleSeconds: -1) == .unknown)
    }

    // MARK: - Idle window bookkeeping

    @Test("Only unattended readings open a window, and overlaps merge")
    func windowRecording() {
        let gate = PresenceGate()
        gate.observe(idleSeconds: 10, at: p0)      // interactive
        gate.observe(idleSeconds: 120, at: p0)     // ambient
        #expect(gate.idleWindows.isEmpty)

        gate.observe(idleSeconds: 3600, at: p0)
        #expect(gate.idleWindows.count == 1)
        #expect(gate.idleWindows[0].start == p0.addingTimeInterval(-3600))
        #expect(gate.idleWindows[0].duration == 3600)

        // A second probe during the same idle stretch extends, never duplicates.
        gate.observe(idleSeconds: 3660, at: p0.addingTimeInterval(60))
        #expect(gate.idleWindows.count == 1)
        #expect(gate.idleWindows[0].end == p0.addingTimeInterval(60))
        #expect(gate.idleWindows[0].duration == 3660)
        #expect(gate.status.windows == 1)
    }

    @Test("Explicit windows, and pruning by age")
    func explicitWindowsAndPruning() {
        let gate = PresenceGate(retention: 600)
        gate.recordIdle(start: p0.addingTimeInterval(-600), end: p0)
        gate.recordIdle(start: p0.addingTimeInterval(-900), end: p0.addingTimeInterval(-500))  // overlaps → merged
        gate.recordIdle(start: p0.addingTimeInterval(-1_000), end: p0.addingTimeInterval(-990)) // separate
        #expect(gate.idleWindows.count == 2)

        gate.prune(before: p0.addingTimeInterval(500))
        #expect(gate.idleWindows.isEmpty)
        // With no windows there is no presence evidence, so nothing fires.
        let hits = gate.egressHits(in: [pgFlow(pgApp("Backup"), host: "sync.example",
                                               sent: 30_000_000, seenAt: p0.addingTimeInterval(-100))],
                                   now: p0.addingTimeInterval(500))
        #expect(hits.isEmpty)
    }

    // MARK: - Correlation

    @Test("Uploads inside an idle window are reported; uploads while typing are not")
    func correlatesUploadsInsideWindows() throws {
        let gate = PresenceGate()
        gate.observe(idleSeconds: 3600, at: p0)     // idle from p0-3600 to p0

        let hits = gate.egressHits(in: [
            pgFlow(pgApp("BackupAgent"), host: "sync.example", sent: 5 * 1_048_576, seenAt: p0.addingTimeInterval(-600)),
            pgFlow(pgApp("Safari"), host: "news.example", sent: 5 * 1_048_576, seenAt: p0.addingTimeInterval(60)),
            pgFlow(pgApp("Updater"), host: "cdn.example", sent: 200_000, seenAt: p0.addingTimeInterval(-100)),
        ], now: p0)

        let hit = try #require(hits.first)
        #expect(hits.count == 1)
        #expect(hit.process == "BackupAgent" && hit.host == "sync.example")
        #expect(hit.bytesOut == 5 * 1_048_576)
        #expect(hit.idleWindowStart == p0.addingTimeInterval(-3600) && hit.idleWindowEnd == p0)
        #expect(hit.idleSeconds == 3000)                 // 50 min into the idle stretch
        #expect(hit.severity == .warning)
        #expect(hit.endpoints == ["443 TCP"])
        #expect(hit.message.contains("BackupAgent sent 5.0 MB to sync.example while you were away (50 min without input)"))
        #expect(hit.message.contains("Presence is evidence, not verdict"))
    }

    @Test("Volume sets the floor and the critical line")
    func volumeThresholds() {
        let gate = PresenceGate()
        gate.observe(idleSeconds: 3600, at: p0)
        let hits = gate.egressHits(in: [
            pgFlow(pgApp("Small"), host: "a.example", sent: 1_048_575, seenAt: p0.addingTimeInterval(-100)),  // just under 1 MB
            pgFlow(pgApp("Floor"), host: "b.example", sent: 1_048_576, seenAt: p0.addingTimeInterval(-100)),
            pgFlow(pgApp("Huge"), host: "c.example", sent: 60 * 1_048_576, seenAt: p0.addingTimeInterval(-100)),
        ], now: p0)
        #expect(hits.map(\.process) == ["Huge", "Floor"])     // largest first, under-floor absent
        #expect(hits[0].severity == .critical)
        #expect(hits[1].severity == .warning)
    }

    @Test("Per-flow volumes sum per process and destination")
    func sumsAcrossPorts() throws {
        let gate = PresenceGate()
        gate.observe(idleSeconds: 3600, at: p0)
        let backup = pgApp("BackupAgent")
        let hits = gate.egressHits(in: [
            pgFlow(backup, host: "sync.example", sent: 600_000, seenAt: p0.addingTimeInterval(-100)),
            pgFlow(backup, host: "sync.example", sent: 700_000, seenAt: p0.addingTimeInterval(-50), port: 8443),
        ], now: p0)
        let hit = try #require(hits.first)
        #expect(hits.count == 1)
        #expect(hit.bytesOut == 1_300_000)
        #expect(hit.endpoints == ["443 TCP", "8443 TCP"])
    }

    @Test("Local, subnet and incoming traffic is never presence evidence")
    func ignoresLocalAndIncoming() {
        let gate = PresenceGate()
        gate.observe(idleSeconds: 3600, at: p0)
        let app = pgApp("Finder")
        let hits = gate.egressHits(in: [
            pgFlow(app, host: "nas.example", sent: 40 * 1_048_576, seenAt: p0.addingTimeInterval(-100), ip: "192.168.1.20"),
            pgFlow(app, host: "mac.example", sent: 40 * 1_048_576, seenAt: p0.addingTimeInterval(-100), onLocalSubnet: true),
            pgFlow(app, host: "peer.example", sent: 40 * 1_048_576, seenAt: p0.addingTimeInterval(-100), direction: .incoming),
        ], now: p0)
        #expect(hits.isEmpty)
    }

    // MARK: - Dedupe

    @Test("Once per process, destination and UTC day — even past the cooldown")
    func dedupesPerProcessHostDay() {
        let gate = PresenceGate(retention: 40 * day)
        gate.recordIdle(start: p0.addingTimeInterval(-3600), end: p0)
        let backup = pgApp("BackupAgent")
        let dayOne = [pgFlow(backup, host: "sync.example", sent: 5 * 1_048_576, seenAt: p0.addingTimeInterval(-600))]

        #expect(gate.egressHits(in: dayOne, now: p0).count == 1)
        // Past the per-process cooldown (3600 s) but still the same UTC day:
        // the day key, not the cooldown, is what keeps it silent.
        #expect(gate.egressHits(in: dayOne, now: p0.addingTimeInterval(7 * 3600)).isEmpty)
        // Another destination is a separate finding.
        #expect(gate.egressHits(in: [pgFlow(backup, host: "other.example", sent: 5 * 1_048_576,
                                           seenAt: p0.addingTimeInterval(-600))],
                                now: p0.addingTimeInterval(7 * 3600)).count == 1)
        // The next UTC day may report the same pair again.
        gate.recordIdle(start: p0.addingTimeInterval(day - 3600), end: p0.addingTimeInterval(day + 600))
        let nextDay = gate.egressHits(in: [pgFlow(backup, host: "sync.example", sent: 5 * 1_048_576,
                                                  seenAt: p0.addingTimeInterval(day))],
                                      now: p0.addingTimeInterval(day + 700))
        #expect(nextDay.count == 1)
        #expect(nextDay.first?.idleSeconds ?? 0 > 0)
    }

    @Test("reset(process:) re-arms one process; reset() clears the windows")
    func resets() {
        let gate = PresenceGate()
        gate.observe(idleSeconds: 3600, at: p0)
        let flows = [pgFlow(pgApp("BackupAgent"), host: "sync.example", sent: 5 * 1_048_576,
                            seenAt: p0.addingTimeInterval(-600))]
        #expect(gate.egressHits(in: flows, now: p0).count == 1)
        #expect(gate.egressHits(in: flows, now: p0).isEmpty)

        gate.reset(process: "backupagent")
        #expect(gate.egressHits(in: flows, now: p0).count == 1)

        gate.reset()
        #expect(gate.idleWindows.isEmpty)
        #expect(gate.egressHits(in: flows, now: p0).isEmpty)
    }

    @Test("The one-call form records the reading and grades in a single step")
    func oneCallForm() throws {
        let gate = PresenceGate()
        let hits = gate.observe(connections: [pgFlow(pgApp("Agent"), host: "drop.example",
                                                     sent: 12 * 1_048_576, seenAt: p0.addingTimeInterval(-100))],
                                idleSeconds: 7_200, at: p0)
        let hit = try #require(hits.first)
        #expect(hit.process == "Agent" && hit.bytesOut == 12 * 1_048_576)
        #expect(hit.idleWindowStart == p0.addingTimeInterval(-7_200))
        #expect(hit.severity == .warning)
        #expect(gate.status.reported == 1)
    }
}
