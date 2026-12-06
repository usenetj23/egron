import Foundation
import Testing
@testable import EgronCore

/// Runs the capture script itself, with a stand-in for tcpdump, so that its ending is tested and not only its text.
@Suite("Live capture script") struct LiveCaptureScriptTests {
    /// Runs the script with `body` in place of tcpdump. Nil when it was still running after 15 s.
    private func run(_ body: String) throws -> (status: Int32, seconds: TimeInterval)? {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("capture-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let tool = folder.appendingPathComponent("tool")
        try "#!/bin/sh\n\(body)\n".write(to: tool, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)

        let shell = try LiveCapture.shellCommand(path: folder.appendingPathComponent("out.pcap").path, ip: "203.0.113.9",
                                                 port: 443, user: "ana", seconds: 1, tool: LiveCapture.shellQuoted(tool.path))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", shell]
        let started = Date()
        try process.run()
        while process.isRunning, Date().timeIntervalSince(started) < 15 { usleep(50_000) }
        guard !process.isRunning else {
            process.terminate()
            return nil
        }
        return (process.terminationStatus, Date().timeIntervalSince(started))
    }

    @Test func endsACaptureThatIgnoresTheRequestToStop() throws {
        // The loop ends by itself after 20 s, so a failing run leaves nothing behind.
        let result = try #require(try run("trap '' INT TERM\ni=0; while [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done"))
        #expect(result.status == 0, "a capture that had to be killed is still a capture")
        #expect(result.seconds < 10)
    }

    @Test func endsACaptureThatStopsWhenAsked() throws {
        let result = try #require(try run("trap 'exit 0' TERM\ni=0; while [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done"))
        #expect(result.status == 0)
    }

    @Test func reportsACaptureThatFailedToStart() throws {
        let result = try #require(try run("exit 3"))
        #expect(result.status == 3)
    }
}
