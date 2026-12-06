import AppKit
import Observation
import EgronCore

/// The packet captures: the saved list and the one that may be running. A capture is the system's tcpdump run with
/// administrator rights, which macOS asks for each time; see `LiveCapture` for what keeps that safe.
@Observable
public final class CaptureCenter {
    /// Runs the privileged shell command that writes `output`, answering with its exit status and messages.
    public typealias Runner = @Sendable (_ shell: String, _ output: URL) async -> (status: Int32, output: String)

    public enum Failure: Error, Equatable {
        case alreadyRunning

        public var message: String {
            switch self {
            case .alreadyRunning: "A capture is already running. Stop it first."
            }
        }
    }

    /// Newest first.
    public private(set) var records: [CaptureRecord] = []
    public private(set) var activeID: UUID?
    /// Shared with other screens, so they can point the window at one capture.
    public var selection: Set<UUID> = []
    /// A capture another screen suggests; the window opens its form with it.
    public var draft: CaptureSpec?
    /// Why the list could not be written last time.
    public private(set) var saveError: String?

    /// Where removed files go.
    @ObservationIgnored var trash: ([URL]) -> Void = { NSWorkspace.shared.recycle($0) }
    @ObservationIgnored private let library: CaptureLibrary
    @ObservationIgnored private let run: Runner
    @ObservationIgnored private var task: Task<Void, Never>?

    public init(directory: URL, run: @escaping Runner = CaptureCenter.privilegedRun) {
        library = CaptureLibrary(directory: directory)
        self.run = run
        records = library.load().map { record in
            guard record.state == .running else { return record }
            var closed = record
            closed.state = .failed
            closed.failure = "Egron quit during the capture."
            return closed
        }
    }

    public var directory: URL { library.directory }
    public func record(id: UUID) -> CaptureRecord? { records.first { $0.id == id } }

    private func stopFile(_ id: UUID) -> URL { library.directory.appendingPathComponent("stop-\(id.uuidString)") }

    /// Starts the capture `spec` describes, into `output` or a new file in the captures folder.
    @discardableResult
    public func start(_ spec: CaptureSpec, to output: URL? = nil,
                      onFinish: ((CaptureRecord) -> Void)? = nil) throws -> UUID {
        guard activeID == nil else { throw Failure.alreadyRunning }
        try spec.validate()
        let started = Date()
        let url = try output ?? library.newOutput(interface: spec.interface, at: started)
        let record = CaptureRecord(path: url.path, startedAt: started, source: .live, state: .running, spec: spec,
                                   filter: try spec.filterExpression(), interface: spec.interface)
        try FileManager.default.createDirectory(at: library.directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let stop = stopFile(record.id)
        let shell = try LiveCapture.shellCommand(spec: spec, path: url.path, user: NSUserName(), stopFile: stop.path)
        try LiveCapture.prepareOutput(at: url)
        // A path captured again replaces what was listed for it.
        records.removeAll { $0.path == url.path }
        records.insert(record, at: 0)
        activeID = record.id
        selection = [record.id]
        save()
        let run = self.run
        task = Task { [weak self] in
            let result = await run(shell, url)
            let packets = await Self.packetCount(url)
            try? FileManager.default.removeItem(at: stop)
            self?.finish(record.id, status: result.status, output: result.output, packets: packets, onFinish: onFinish)
        }
        return record.id
    }

    private func finish(_ id: UUID, status: Int32, output: String, packets: Int?, onFinish: ((CaptureRecord) -> Void)?) {
        activeID = nil
        guard let i = records.firstIndex(where: { $0.id == id }) else { return }
        var record = records[i]
        record.endedAt = Date()
        if LiveCapture.succeeded(status: status, fileExists: FileManager.default.fileExists(atPath: record.path)) {
            record.state = .finished
            record.packets = packets
            record.dropped = LiveCapture.droppedPackets(in: output)
        } else {
            record.state = .failed
            let said = output.replacingOccurrences(of: "\r", with: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
            record.failure = said.isEmpty ? "tcpdump exited with status \(status)." : said
        }
        records[i] = record
        save()
        onFinish?(record)
    }

    /// Asks the running capture to end; the root shell notices the file within a second.
    public func stop() {
        guard let activeID else { return }
        FileManager.default.createFile(atPath: stopFile(activeID).path, contents: nil)
    }

    func waitForActive() async { await task?.value }

    /// Lists a file made elsewhere; a path already listed keeps its record.
    @discardableResult
    public func addFile(_ url: URL, source: CaptureRecord.Source) -> UUID {
        if let existing = records.first(where: { $0.path == url.path }) { return existing.id }
        let date = (try? url.resourceValues(forKeys: [.creationDateKey]))?.creationDate ?? Date()
        let record = CaptureRecord(path: url.path, startedAt: date, source: source)
        records.insert(record, at: records.firstIndex { $0.startedAt < date } ?? records.endIndex)
        save()
        return record.id
    }

    /// Takes captures off the list and moves their files to the Trash. A running one stays.
    public func remove(_ ids: Set<UUID>) {
        let gone = records.filter { ids.contains($0.id) && $0.id != activeID }
        guard !gone.isEmpty else { return }
        records.removeAll { record in gone.contains { $0.id == record.id } }
        selection.subtract(gone.map(\.id))
        trash(gone.map(\.url).filter { FileManager.default.fileExists(atPath: $0.path) })
        save()
    }

    private func save() {
        do {
            try library.save(records)
            saveError = nil
        } catch {
            saveError = error.localizedDescription
        }
    }

    @concurrent private static func packetCount(_ url: URL) async -> Int? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return PcapReader.summarize(data, maxStrings: 0, maxFlows: 0).packetCount
    }

    public nonisolated static let privilegedRun: Runner = { shell, _ in
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                process.arguments = ["-e", LiveCapture.appleScript(running: shell)]
                process.standardInput = Pipe()
                let pipe = Pipe()
                process.standardOutput = pipe
                process.standardError = pipe
                do {
                    try process.run()
                    let data = pipe.fileHandleForReading.readDataToEndOfFile()
                    process.waitUntilExit()
                    continuation.resume(returning: (process.terminationStatus, String(decoding: data, as: UTF8.self)))
                } catch {
                    continuation.resume(returning: (1, error.localizedDescription))
                }
            }
        }
    }
}
