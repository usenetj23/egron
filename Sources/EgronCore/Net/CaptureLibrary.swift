import Foundation

/// One saved capture or exported flow file, as listed in the Packet Captures window.
public struct CaptureRecord: Sendable, Codable, Hashable, Identifiable {
    public enum Source: String, Sendable, Codable {
        /// tcpdump run by Egron, with packet contents.
        case live
        /// Headers and timings written from what Egron saw.
        case metadata
        /// A file the user added.
        case imported
    }
    public enum State: String, Sendable, Codable {
        case running, finished, failed
    }

    public var id: UUID
    public var path: String
    public var startedAt: Date
    public var endedAt: Date?
    public var source: Source
    public var state: State
    /// What was asked for; nil for files Egron did not capture.
    public var spec: CaptureSpec?
    /// The filter in tcpdump's words; empty for none.
    public var filter: String
    public var interface: String
    public var packets: Int?
    public var dropped: Int?
    public var failure: String?

    public init(id: UUID = UUID(), path: String, startedAt: Date, endedAt: Date? = nil, source: Source, state: State = .finished,
                spec: CaptureSpec? = nil, filter: String = "", interface: String = "", packets: Int? = nil, dropped: Int? = nil,
                failure: String? = nil) {
        self.id = id; self.path = path; self.startedAt = startedAt; self.endedAt = endedAt; self.source = source
        self.state = state; self.spec = spec; self.filter = filter; self.interface = interface
        self.packets = packets; self.dropped = dropped; self.failure = failure
    }

    public var name: String { (path as NSString).lastPathComponent }
    public var url: URL { URL(fileURLWithPath: path) }
}

/// The folder new captures go to and the index of everything listed. The files stay ordinary pcap files; the index
/// only remembers them.
public struct CaptureLibrary: Sendable {
    public let directory: URL
    private var index: URL { directory.appendingPathComponent("index.json") }

    public init(directory: URL) { self.directory = directory }

    public func load() -> [CaptureRecord] {
        guard let data = try? Data(contentsOf: index) else { return [] }
        if let records = try? JSONDecoder().decode([CaptureRecord].self, from: data) { return records }
        let aside = directory.appendingPathComponent("index.damaged-\(UUID().uuidString).json")
        try? FileManager.default.moveItem(at: index, to: aside)
        return []
    }

    public func save(_ records: [CaptureRecord]) throws {
        try createDirectory()
        try JSONEncoder().encode(records).write(to: index, options: .atomic)
    }

    /// A path in the folder that no file has yet.
    public func newOutput(interface: String, at date: Date) throws -> URL {
        try createDirectory()
        let format = DateFormatter()
        format.locale = Locale(identifier: "en_US_POSIX")
        format.dateFormat = "yyyyMMdd-HHmmss"
        let base = "\(interface)-\(format.string(from: date))"
        var url = directory.appendingPathComponent("\(base).pcap")
        var n = 2
        while FileManager.default.fileExists(atPath: url.path) {
            url = directory.appendingPathComponent("\(base)-\(n).pcap")
            n += 1
        }
        return url
    }

    /// Captures hold other people's data, so the folder is the owner's alone.
    private func createDirectory() throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
    }
}
