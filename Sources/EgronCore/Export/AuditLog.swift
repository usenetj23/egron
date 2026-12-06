import CryptoKit
import Foundation

/// An append-only record of security relevant events in which every entry carries the hash of the one before it,
/// so editing or removing an earlier entry is detected. Cutting entries off the end, or rewriting the whole file,
/// is not: the file is on the same Mac as whoever might do that.
public final class AuditLog: @unchecked Sendable {
    public enum Check: Equatable, Sendable {
        case intact(entries: Int)
        /// The first entry, counted from 1, that does not follow from the ones before it.
        case broken(atEntry: Int)
    }

    private struct Entry: Codable {
        var sequence: Int
        var time: Int
        var event: String
        var detail: String
        var previous: String
        var hash: String

        func expectedHash() -> String {
            var body = self
            body.hash = ""
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            return ConfigurationWatch.digest(of: (try? encoder.encode(body)) ?? Data())
        }
    }

    private static let genesis = String(repeating: "0", count: 64)

    public let url: URL
    private let queue = DispatchQueue(label: "egron.audit")
    /// Sequence and hash of the last entry, read once from the file. Only touched on `queue`.
    private var tail: (sequence: Int, hash: String)?

    public init(url: URL) { self.url = url }

    public func append(_ event: String, _ detail: String, at date: Date = Date()) {
        queue.async { self.write(event, detail, at: date) }
    }

    /// Waits for the appends made so far.
    public func flush() { queue.sync {} }

    public func verify() -> Check {
        queue.sync {
            var previous = Self.genesis
            var count = 0
            for line in lines() {
                guard let entry = try? JSONDecoder().decode(Entry.self, from: Data(line.utf8)),
                      entry.sequence == count + 1, entry.previous == previous, entry.hash == entry.expectedHash() else {
                    return .broken(atEntry: count + 1)
                }
                previous = entry.hash
                count += 1
            }
            return .intact(entries: count)
        }
    }

    private func lines() -> [Substring] {
        ((try? String(contentsOf: url, encoding: .utf8)) ?? "").split(separator: "\n")
    }

    private func write(_ event: String, _ detail: String, at date: Date) {
        let last = tail ?? lines().last.flatMap { try? JSONDecoder().decode(Entry.self, from: Data($0.utf8)) }
            .map { ($0.sequence, $0.hash) } ?? (0, Self.genesis)
        var entry = Entry(sequence: last.sequence + 1, time: Int(date.timeIntervalSince1970), event: event,
                          detail: detail, previous: last.hash, hash: "")
        entry.hash = entry.expectedHash()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard var data = try? encoder.encode(entry) else { return }
        data.append(0x0A)
        if !FileManager.default.fileExists(atPath: url.path) {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        guard let handle = try? FileHandle(forWritingTo: url) else { return }
        defer { try? handle.close() }
        guard (try? handle.seekToEnd()) != nil, (try? handle.write(contentsOf: data)) != nil else { return }
        tail = (entry.sequence, entry.hash)
    }
}
