import Foundation
import Testing
@testable import EgronCore

@Suite("Detonation hand-off") struct DetonationTests {
    private func folder() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("det-\(UUID().uuidString)", isDirectory: true) }
    private func finding(_ entity: String) -> SecurityAlert {
        SecurityAlert(kind: .beacon, severity: .warning, message: "m", entity: entity, appNames: [], occurredAt: Fx.t0)
    }
    private func connection(host: String, ip: String) -> Connection {
        Connection(id: UUID().uuidString, app: Fx.slack, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp),
                   direction: .outgoing, interface: .wifi, state: .closed, firstSeen: Fx.t0, lastSeen: Fx.t0,
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    @Test func capturesOnlyTheFlowsOfTheEntityPrivately() throws {
        let dir = folder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let flows = [connection(host: "c2.example", ip: "203.0.113.5"), connection(host: "other.example", ip: "203.0.113.6")]
        let capture = try #require(try Detonation.capture(finding("c2.example"), connections: flows, in: dir))
        #expect(try Data(contentsOf: capture).count
                == PcapWriter.data(connections: [flows[0]]).count)
        #expect(try FileManager.default.attributesOfItem(atPath: capture.path)[.posixPermissions] as? Int == 0o600)
        #expect(capture.deletingLastPathComponent().standardizedFileURL == dir.standardizedFileURL)
        #expect(try Detonation.capture(finding("nothing.example"), connections: flows, in: dir) == nil)
    }

    @Test func keepsTheNewestCapturesOnly() throws {
        let dir = folder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let flows = (0..<25).map { connection(host: "h\($0).example", ip: "203.0.113.\($0 + 1)") }
        for i in 0..<25 { _ = try Detonation.capture(finding("h\(i).example"), connections: flows, in: dir) }
        let kept = try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasSuffix(".pcap") }
        #expect(kept.count == Detonation.maxFiles)
    }

    @Test func runsTheChosenAnalyzerWithoutAShell() async throws {
        let dir = folder()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let script = dir.appendingPathComponent("an alyzer;.sh")
        try "#!/bin/sh\necho \"got $1\"\nexit 3\n".write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
        let report = await Detonation.analyze(with: script.path, capture: dir.appendingPathComponent("x.pcap"))
        #expect(report.exitCode == 3)
        #expect(report.output.contains("x.pcap"))
        let missing = await Detonation.analyze(with: "relative/tool", capture: dir)
        #expect(missing.exitCode == nil)
    }

    @Test func stopsAnAnalyzerThatNeverEnds() async throws {
        let report = await Detonation.analyze(with: "/usr/bin/yes", capture: URL(fileURLWithPath: "/dev/null"), timeout: 0.5)
        #expect(report.output.utf8.count <= Detonation.maxOutputBytes)
        #expect(report.exitCode != 0)
    }
}
