import Testing
import Foundation
import Darwin
@testable import EgronCore

@Suite("Tripwire canaries")
struct TripwireTests {
    private func tempMonitor() -> (TripwireMonitor, URL) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("egron-tripwire-\(UUID().uuidString)", isDirectory: true)
        return (TripwireMonitor(directory: dir), dir)
    }

    @Test("ensureCanaries creates files whose content matches the recorded hash")
    func canariesCreated() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        let created = try monitor.ensureCanaries(count: 3)
        #expect(created.count == 3)
        #expect(monitor.managedFiles.count == 3)
        for file in created {
            let data = try Data(contentsOf: URL(fileURLWithPath: file.path))
            #expect(TripwireMonitor.sha256(data) == file.expectedHash)
        }
    }

    @Test("ensureCanaries is idempotent — a second call adds nothing")
    func canariesIdempotent() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try monitor.ensureCanaries(count: 3)
        _ = try monitor.ensureCanaries(count: 3)
        #expect(monitor.managedFiles.count == 3)
    }

    @Test("scan is silent on untouched canaries")
    func scanClean() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try monitor.ensureCanaries(count: 2)
        #expect(monitor.scan().isEmpty)
    }

    @Test("scan reports modified content (the encryption signature)")
    func scanModified() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        let created = try monitor.ensureCanaries(count: 2)
        try Data("encrypted-by-ransomware".utf8).write(to: URL(fileURLWithPath: created[0].path))
        let findings = monitor.scan()
        #expect(findings.count == 1)
        #expect(findings.first?.kind == .modified)
        #expect(findings.first?.path == created[0].path)
    }

    @Test("scan reports deleted canaries")
    func scanDeleted() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        let created = try monitor.ensureCanaries(count: 2)
        try FileManager.default.removeItem(at: URL(fileURLWithPath: created[1].path))
        let findings = monitor.scan()
        #expect(findings.count == 1)
        #expect(findings.first?.kind == .deleted)
    }

    @Test("forget stops managing a path without touching the file")
    func forget() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        let created = try monitor.ensureCanaries(count: 2)
        monitor.forget(path: created[0].path)
        #expect(monitor.managedFiles.count == 1)
        #expect(FileManager.default.fileExists(atPath: created[0].path))
    }

    @Test("reset recreates the whole set")
    func reset() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        let old = try monitor.ensureCanaries(count: 2)
        try monitor.reset(count: 4)
        #expect(monitor.managedFiles.count == 4)
        #expect(monitor.scan().isEmpty)
        for file in old {
            #expect(!monitor.managedFiles.contains(where: { $0.path == file.path }))
        }
    }

    @Test("monitor state survives a JSON round trip")
    func persistence() throws {
        let (monitor, dir) = tempMonitor()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try monitor.ensureCanaries(count: 2)
        let data = try monitor.encodeToJSON()
        let restored = TripwireMonitor.decodeFromJSON(data)
        #expect(restored.managedFiles == monitor.managedFiles)
        #expect(restored.scan().isEmpty)
    }

    @Test("decodeFromJSON tolerates garbage")
    func tolerantDecode() {
        let monitor = TripwireMonitor.decodeFromJSON(Data("not json".utf8))
        #expect(monitor.managedFiles.isEmpty)
    }
}

@Suite("Honeyports")
struct HoneyPortTests {
    /// Loopback delivery can lag `sendto`'s return by a few milliseconds — the kernel rx
    /// path hands the datagram over asynchronously — so a single immediate poll can
    /// legitimately see nothing. Poll until something arrives or the budget (~300 ms)
    /// runs out. The app has no such race: a datagram that misses a poll stays queued
    /// for the next one.
    func drain(_ monitor: HoneyPortMonitor, now: Date = Date(), budgetMs: Int = 300) -> [HoneyPortHit] {
        let deadline = Date().addingTimeInterval(TimeInterval(budgetMs) / 1000)
        while true {
            let hits = monitor.poll(now: now)
            if !hits.isEmpty || Date() >= deadline { return hits }
            usleep(2_000)
        }
    }

    @Test("start binds and a datagram to the port is one finding")
    func hit() throws {
        let monitor = HoneyPortMonitor()
        defer { monitor.stop() }
        let port = try monitor.start()
        #expect(port > 0)
        #expect(monitor.listeningPort == port)

        let sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        defer { close(sender) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let payload = [UInt8]("probe".utf8)
        _ = payload.withUnsafeBufferPointer { buf in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(sender, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }

        let hits = drain(monitor)
        #expect(hits.count == 1)
        #expect(hits.first?.port == port)
    }

    @Test("a flood on the same port is rate-limited to one finding per minute")
    func rateLimited() throws {
        let monitor = HoneyPortMonitor()
        defer { monitor.stop() }
        let port = try monitor.start()

        let sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        defer { close(sender) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        func burst() {
            let payload = [UInt8]("flood".utf8)
            payload.withUnsafeBufferPointer { buf in
                withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        for _ in 0..<5 {
                            sendto(sender, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
            }
        }
        burst()
        let first = drain(monitor)
        #expect(first.count == 1)
        // A second burst inside the window is swallowed. Drain at a clock still inside
        // the 60-second limit — including late deliveries — and assert nothing new fires.
        burst()
        let second = drain(monitor, now: Date().addingTimeInterval(10))
        #expect(second.isEmpty)
        // After the rate-limit window the same port can fire again.
        burst()
        let third = drain(monitor, now: Date().addingTimeInterval(120))
        #expect(third.count == 1)
    }

    @Test("poll without a listener is silent, stop is idempotent")
    func idle() {
        let monitor = HoneyPortMonitor()
        #expect(monitor.poll().isEmpty)
        monitor.stop()
        monitor.stop()
    }
}