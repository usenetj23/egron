//
//  Tripwire.swift
//  EgronCore
//
//  Ransomware canaries and honeyports ("Tripwire").
//
//  A canary file is a document nobody opens on purpose. Ransomware that starts
//  encrypting or rewriting user documents trips over it within one scan cycle,
//  long before the real files matter. A honeyport is a listener on a port no
//  legitimate process uses; anything that connects to it is by definition not
//  normal traffic.
//
//  Both are detection-only. The only files this code ever writes or deletes are
//  the canaries it created itself, tracked by path. The technique is standard EDR
//  practice (canary tokens, honeypot ports); the implementation here is original
//  and deliberately conservative.
//

import Foundation
import CryptoKit

// MARK: - Canary files

/// One managed canary file and the hash its content must keep.
public struct TripwireFile: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    /// Absolute path of the canary file.
    public var path: String
    /// SHA-256 of the content the canary was created with.
    public var expectedHash: String
    public var createdAt: Date
    /// When a scan first found this canary modified or deleted. A tripped canary is
    /// reported once and then left out of later scans; it stays tracked so that
    /// `removeCanaries()` still cleans it up.
    public var trippedAt: Date?

    public init(id: UUID = UUID(), path: String, expectedHash: String, createdAt: Date = Date(), trippedAt: Date? = nil) {
        self.id = id
        self.path = path
        self.expectedHash = expectedHash
        self.createdAt = createdAt
        self.trippedAt = trippedAt
    }

    /// The folder the canary lives in.
    public var directoryPath: String { URL(fileURLWithPath: path).deletingLastPathComponent().standardizedFileURL.path }
}

/// What a scan found wrong with a canary.
public struct TripwireFinding: Sendable, Equatable, Identifiable {
    public enum Kind: String, Sendable, Codable {
        /// The file exists but its content changed — the encryption signature.
        case modified
        /// The file is gone — destructive ransomware, a rename to `.locked`, or cleanup.
        case deleted
    }

    public var id: String { "\(path):\(kind.rawValue)" }
    public var path: String
    public var kind: Kind
    public var detectedAt: Date

    public init(path: String, kind: Kind, detectedAt: Date) {
        self.path = path
        self.kind = kind
        self.detectedAt = detectedAt
    }
}

/// Manages a set of canary files, by default inside one directory, optionally spread
/// over several (`ensureCanaries(in:count:now:)`).
///
/// Every file it writes is tracked by path and hash; `removeCanaries()` and `reset`
/// only ever delete tracked files, never anything else in the folder, and creation
/// never overwrites an existing file.
public final class TripwireMonitor: @unchecked Sendable {
    /// Default home: ~/Library/Application Support/Egron/Tripwire/
    public static var defaultDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return base.appendingPathComponent("Egron/Tripwire", isDirectory: true)
    }

    /// File names start with this, so the user can recognise (and search for) them.
    public static let fileNamePrefix = "Egron Canary"

    private let directory: URL
    private let lock = NSLock()
    private var files: [TripwireFile] = []

    public init(directory: URL = TripwireMonitor.defaultDirectory) {
        self.directory = directory
    }

    /// The canaries currently under management (for display and persistence).
    public var managedFiles: [TripwireFile] {
        lock.lock(); defer { lock.unlock() }
        return files
    }

    /// Makes sure `count` untripped canaries exist in the monitor's own directory.
    @discardableResult
    public func ensureCanaries(count: Int = 3, now: Date = Date()) throws -> [TripwireFile] {
        try ensureCanaries(in: directory, count: count, now: now)
    }

    /// Creates canaries in `folder` until it holds `count` untripped ones, and records their
    /// hashes. Existing canaries are kept, so a second call with the same count adds nothing;
    /// a name already taken by any file is skipped, never overwritten.
    @discardableResult
    public func ensureCanaries(in folder: URL, count: Int, now: Date = Date()) throws -> [TripwireFile] {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let folderPath = folder.standardizedFileURL.path
        lock.lock(); defer { lock.unlock() }
        var created: [TripwireFile] = []
        while files.filter({ $0.trippedAt == nil && $0.directoryPath == folderPath }).count < count {
            // A short random tag keeps names unique, so a reset never reuses an old path.
            let tag = UUID().uuidString.prefix(4).lowercased()
            let url = folder.appendingPathComponent("\(Self.fileNamePrefix) \(tag).txt")
            guard !FileManager.default.fileExists(atPath: url.path) else { continue }
            let content = Self.canaryContent()
            try content.write(to: url, options: .withoutOverwriting)
            let file = TripwireFile(path: url.standardizedFileURL.path, expectedHash: Self.sha256(content), createdAt: now)
            files.append(file)
            created.append(file)
        }
        return created
    }

    /// Checks every untripped canary: existence, then content hash. Never modifies anything.
    public func scan(now: Date = Date()) -> [TripwireFinding] {
        lock.lock(); let snapshot = files.filter { $0.trippedAt == nil }; lock.unlock()
        var findings: [TripwireFinding] = []
        for file in snapshot {
            let url = URL(fileURLWithPath: file.path)
            guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
                findings.append(TripwireFinding(path: file.path, kind: .deleted, detectedAt: now))
                continue
            }
            if Self.sha256(data) != file.expectedHash {
                findings.append(TripwireFinding(path: file.path, kind: .modified, detectedAt: now))
            }
        }
        return findings
    }

    /// Marks a canary as reported: later scans skip it, so one tampering is one finding.
    public func markTripped(path: String, at date: Date) {
        lock.lock(); defer { lock.unlock() }
        guard let index = files.firstIndex(where: { $0.path == path }), files[index].trippedAt == nil else { return }
        files[index].trippedAt = date
    }

    /// Drops a canary from management without touching the file on disk (used when
    /// the user confirms a finding was legitimate, e.g. they edited the file).
    public func forget(path: String) {
        lock.lock(); defer { lock.unlock() }
        files.removeAll { $0.path == path }
    }

    /// Deletes every tracked canary file (tripped ones included) and stops tracking them.
    /// Files this monitor did not create are never touched.
    public func removeCanaries() {
        lock.lock()
        let tracked = files
        files.removeAll()
        lock.unlock()
        for file in tracked {
            try? FileManager.default.removeItem(atPath: file.path)
        }
    }

    /// Removes the old canaries and creates fresh ones in the monitor's own directory,
    /// after the user confirmed the old ones were legitimately changed.
    public func reset(count: Int = 3, now: Date = Date()) throws {
        removeCanaries()
        _ = try ensureCanaries(count: count, now: now)
    }

    // MARK: - Persistence

    private struct Stored: Codable {
        var directory: String?
        var files: [TripwireFile]
    }

    public func encodeToJSON() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        return try JSONEncoder().encode(Stored(directory: directory.path, files: files))
    }

    /// Restores a monitor saved by `encodeToJSON`. Unreadable data gives an empty monitor.
    public static func decodeFromJSON(_ data: Data) -> TripwireMonitor {
        let stored = try? JSONDecoder().decode(Stored.self, from: data)
        let monitor = TripwireMonitor(directory: stored?.directory.map { URL(fileURLWithPath: $0, isDirectory: true) }
                                      ?? TripwireMonitor.defaultDirectory)
        if let stored {
            monitor.lock.lock()
            monitor.files = stored.files
            monitor.lock.unlock()
        }
        return monitor
    }

    /// Plain text a person opening the file can understand, plus a random token so the
    /// hash cannot collide with any real document.
    static func canaryContent() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in bytes.indices { bytes[i] = UInt8.random(in: UInt8.min...UInt8.max) }
        let token = bytes.map { String(format: "%02x", $0) }.joined()
        let text = """
        This file is a ransomware canary placed by Egron.
        Please leave it unchanged: Egron raises an alert when it is modified, renamed or deleted.
        To remove it, turn off canary files in Egron Settings, Security, Tripwire.

        \(token)

        """
        return Data(text.utf8)
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Honeyports

/// One datagram observed on a honeyport.
public struct HoneyPortHit: Sendable, Equatable, Identifiable {
    public var id: String { "\(port)@\(detectedAt.timeIntervalSince1970)" }
    public var port: UInt16
    /// The sender's address as text, empty when the kernel did not report one.
    public var source: String
    public var detectedAt: Date

    public init(port: UInt16, source: String = "", detectedAt: Date) {
        self.port = port
        self.source = source
        self.detectedAt = detectedAt
    }
}

/// Listens on a port nothing legitimate uses; every packet is a finding.
///
/// Binds 127.0.0.1 only: it catches local processes probing or forwarding into the
/// machine. An external honeyport would need an explicit allow rule in the filter
/// to receive anything at all, which is a decision for the user, not a default —
/// documented here so the limitation is not a surprise.
public final class HoneyPortMonitor: @unchecked Sendable {
    /// A UDP port scanners probe (SQL Server's browser service) that nothing on a Mac uses.
    public static let defaultPort: UInt16 = 1434
    /// One hit per port per this many seconds, so a flood is one finding, not thousands.
    public static let hitInterval: TimeInterval = 60

    /// UDP because a datagram is one observation; TCP would need connection handling
    /// and half-open bookkeeping for the same signal.
    private var socketFD: Int32 = -1
    private let lock = NSLock()
    private var lastHitPerPort: [UInt16: Date] = [:]

    public init() {}

    deinit {
        if socketFD >= 0 { close(socketFD) }
    }

    /// The bound port, or nil when not listening.
    public var listeningPort: UInt16? {
        lock.lock(); defer { lock.unlock() }
        return socketFD >= 0 ? assignedPort : nil
    }
    private var assignedPort: UInt16 = 0

    /// Binds 127.0.0.1 on `port` (0 = let the system pick an ephemeral port).
    @discardableResult
    public func start(port: UInt16 = 0) throws -> UInt16 {
        lock.lock(); defer { lock.unlock() }
        guard socketFD < 0 else { return assignedPort }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw HoneyPortError.socketFailed }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else { let code = errno; close(fd); throw HoneyPortError.bindFailed(code) }
        // The drain loop in `poll()` needs recvfrom to return EAGAIN when the queue is
        // empty; a blocking socket would park the caller there forever on the first
        // empty poll, so the socket goes non-blocking right after the bind.
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        // Learn the ephemeral port the kernel chose when port == 0. The inout
        // address length stays inside the rebound closure — passing it alongside a
        // capturing closure trips a compiler diagnostic crash.
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let gotName = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                getsockname(fd, sockPtr, &len)
            }
        }
        if gotName == 0 {
            assignedPort = UInt16(bigEndian: bound.sin_port)
        } else {
            assignedPort = port
        }
        socketFD = fd
        return assignedPort
    }

    /// Drains the socket without blocking; each datagram is one hit, rate-limited
    /// per port so a flood does not produce thousands of alerts.
    public func poll(now: Date = Date()) -> [HoneyPortHit] {
        lock.lock(); defer { lock.unlock() }
        guard socketFD >= 0 else { return [] }
        let fd = socketFD
        var buffer = [UInt8](repeating: 0, count: 512)
        var fresh: [HoneyPortHit] = []
        // Non-blocking drain: read whatever arrived since the last poll. A zero-length
        // datagram is a valid probe: only a negative result (EAGAIN once the queue is
        // empty, or an error) ends the drain.
        while true {
            var from = sockaddr_in()
            var fromLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = buffer.withUnsafeMutableBytes { bytes in
                withUnsafeMutablePointer(to: &from) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        recvfrom(fd, bytes.baseAddress, bytes.count, 0, sockPtr, &fromLength)
                    }
                }
            }
            if n < 0 { break }
            if let last = lastHitPerPort[assignedPort], now.timeIntervalSince(last) < Self.hitInterval { continue }
            lastHitPerPort[assignedPort] = now
            fresh.append(HoneyPortHit(port: assignedPort, source: Self.text(of: from.sin_addr), detectedAt: now))
        }
        return fresh
    }

    public func stop() {
        lock.lock(); defer { lock.unlock() }
        if socketFD >= 0 { close(socketFD); socketFD = -1 }
        lastHitPerPort = [:]
    }

    private static func text(of address: in_addr) -> String {
        var copy = address
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &copy, &buffer, socklen_t(buffer.count)) != nil else { return "" }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    public enum HoneyPortError: Error { case socketFailed, bindFailed(Int32) }
}
