import Foundation
import Testing
@testable import EgronCore
@testable import EgronUI

@MainActor @Suite("Packet captures") struct CaptureCenterTests {
    private let directory = FileManager.default.temporaryDirectory.appendingPathComponent("center-\(UUID().uuidString)")

    /// A stand-in for the privileged run: writes the file tcpdump would and answers with its messages.
    private func center(status: Int32 = 0, output: String = "2 packets dropped by kernel", writes: Bool = true) -> CaptureCenter {
        CaptureCenter(directory: directory) { _, file in
            if writes { try? PcapWriter.data(connections: []).write(to: file) }
            return (status, output)
        }
    }

    @Test func aFinishedCaptureIsListedWithItsCounters() async throws {
        let c = center()
        let id = try c.start(CaptureSpec(interface: "en0", seconds: 5, ports: .init(values: "443")))
        #expect(c.activeID == id)
        await c.waitForActive()
        let record = try #require(c.records.first)
        #expect(c.activeID == nil)
        #expect(record.state == .finished && record.dropped == 2 && record.packets == 0)
        #expect(record.filter == "(port 443)" && record.interface == "en0")
        #expect(CaptureCenter(directory: directory).records == c.records, "the list survives a restart")
    }

    @Test func importedRulesAreKeptAndCanBeRemoved() throws {
        let source = FileManager.default.temporaryDirectory.appendingPathComponent("rules-\(UUID().uuidString).rules")
        try Data(#"alert tcp any any -> any any (msg:"x"; content:"x"; sid:1;)"#.utf8).write(to: source)
        let c = center()
        #expect(!c.hasRules)
        try c.importRules([source])
        #expect(c.hasRules && c.rulesRevision == 1)
        #expect(PacketRuleSet(text: try String(contentsOf: c.rulesURL, encoding: .utf8)).rules.map(\.sid) == [1])
        #expect(CaptureCenter(directory: directory).hasRules, "the rules survive a restart")
        try Data([0xff, 0xfe, 0x00]).write(to: source)
        #expect(throws: CaptureCenter.Failure.rulesNotText) { try c.importRules([source]) }
        c.removeRules()
        #expect(!c.hasRules && !FileManager.default.fileExists(atPath: c.rulesURL.path))
    }

    @Test func readyRulesStaySwitchedOn() {
        let c = center()
        c.setBuiltInRules([1_000_001, 1_000_006])
        #expect(c.rulesRevision == 1)
        #expect(CaptureCenter(directory: directory).builtInRules == [1_000_001, 1_000_006])
    }

    @Test func aFailedCaptureSaysWhy() async throws {
        let c = center(status: 1, output: "User canceled.", writes: false)
        try c.start(CaptureSpec())
        await c.waitForActive()
        #expect(c.records.first?.state == .failed)
        #expect(c.records.first?.failure == "User canceled.")
    }

    @Test func onlyOneCaptureRunsAtATime() throws {
        let c = center()
        try c.start(CaptureSpec())
        #expect(throws: CaptureCenter.Failure.alreadyRunning) { try c.start(CaptureSpec()) }
    }

    @Test func anInvalidSpecStartsNothing() {
        let c = center()
        #expect(throws: CaptureSpec.Invalid.self) { try c.start(CaptureSpec(ports: .init(values: "x"))) }
        #expect(c.records.isEmpty && c.activeID == nil)
    }

    @Test func aCaptureLeftRunningByAQuitIsClosedOnLoad() throws {
        try CaptureLibrary(directory: directory).save([CaptureRecord(path: "/nowhere.pcap", startedAt: Date(), source: .live, state: .running)])
        #expect(CaptureCenter(directory: directory).records.first?.state == .failed)
    }

    @Test func removingForgetsTheRecordAndHandsOverTheFile() async throws {
        let c = center()
        var trashed: [URL] = []
        c.trash = { trashed = $0 }
        try c.start(CaptureSpec())
        await c.waitForActive()
        let record = try #require(c.records.first)
        c.remove([record.id])
        #expect(c.records.isEmpty && trashed == [record.url])
    }

    @Test func anAddedFileIsListedOnce() throws {
        let c = center()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let file = directory.appendingPathComponent("old.pcap")
        try PcapWriter.data(connections: []).write(to: file)
        #expect(c.addFile(file, source: .imported) == c.addFile(file, source: .imported))
        #expect(c.records.count == 1)
    }
}
