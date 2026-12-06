import Foundation
import Testing
@testable import EgronCore

@Suite("Capture library") struct CaptureLibraryTests {
    private func folder() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("captures-\(UUID().uuidString)")
    }

    @Test func keepsRecordsAcrossLoads() throws {
        let library = CaptureLibrary(directory: folder())
        defer { try? FileManager.default.removeItem(at: library.directory) }
        #expect(library.load().isEmpty)
        let record = CaptureRecord(path: "/tmp/a.pcap", startedAt: Date(timeIntervalSince1970: 100), source: .imported)
        try library.save([record])
        #expect(library.load() == [record])
    }

    @Test func aDamagedIndexIsSetAsideNotOverwritten() throws {
        let library = CaptureLibrary(directory: folder())
        defer { try? FileManager.default.removeItem(at: library.directory) }
        try FileManager.default.createDirectory(at: library.directory, withIntermediateDirectories: true)
        try Data("not json".utf8).write(to: library.directory.appendingPathComponent("index.json"))
        #expect(library.load().isEmpty)
        let kept = try FileManager.default.contentsOfDirectory(atPath: library.directory.path)
        #expect(kept.contains { $0.hasPrefix("index.damaged") })
    }

    @Test func newFilesNeverReuseAName() throws {
        let library = CaptureLibrary(directory: folder())
        defer { try? FileManager.default.removeItem(at: library.directory) }
        let when = Date(timeIntervalSince1970: 1_000_000)
        let first = try library.newOutput(interface: "en0", at: when)
        try Data().write(to: first)
        let second = try library.newOutput(interface: "en0", at: when)
        #expect(first != second)
        #expect(first.lastPathComponent.hasPrefix("en0-") && first.pathExtension == "pcap")
    }
}
