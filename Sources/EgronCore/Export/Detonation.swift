import Foundation

/// Hands a finding's recorded flows to an analyzer the user chose. Egron neither runs nor judges the traffic:
/// the capture holds the headers and timings Egron saw (no payload), and the analyzer says what it makes of it.
public enum Detonation {
    public static let maxFiles = 20
    public static let maxTotalBytes = 64 * 1_048_576
    public static let maxOutputBytes = 4_096

    public struct Report: Sendable, Equatable {
        /// nil when the analyzer could not be started.
        public var exitCode: Int32?
        public var output: String
    }

    /// Writes the flows with `alert.entity` as their host or address. Returns nil when none are recorded.
    public static func capture(_ alert: SecurityAlert, connections: [Connection], in directory: URL) throws -> URL? {
        let flows = connections.filter { $0.endpoint.host == alert.entity || $0.endpoint.ip == alert.entity }
        guard !flows.isEmpty else { return nil }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // The identifier holds a remote name: only its hash goes into the file name.
        let name = "\(alert.kind.rawValue)-\(ConfigurationWatch.digest(of: Data(alert.id.utf8)).prefix(16)).pcap"
        let url = directory.appendingPathComponent(name)
        try? FileManager.default.removeItem(at: url)
        guard FileManager.default.createFile(atPath: url.path, contents: PcapWriter.data(connections: flows),
                                             attributes: [.posixPermissions: 0o600]) else {
            throw CocoaError(.fileWriteUnknown)
        }
        prune(directory, keeping: url)
        return url
    }

    private static func prune(_ directory: URL, keeping newest: URL) {
        let keys: [URLResourceKey] = [.contentModificationDateKey, .fileSizeKey]
        let files = ((try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: keys)) ?? [])
            .filter { $0.pathExtension == "pcap" }
            .map { url -> (url: URL, date: Date, size: Int) in
                let values = try? url.resourceValues(forKeys: Set(keys))
                return (url, values?.contentModificationDate ?? .distantPast, values?.fileSize ?? 0)
            }
            .sorted { ($0.url.lastPathComponent == newest.lastPathComponent ? .distantFuture : $0.date)
                > ($1.url.lastPathComponent == newest.lastPathComponent ? .distantFuture : $1.date) }
        var total = 0
        for (index, file) in files.enumerated() {
            total += file.size
            if index >= maxFiles || (total > maxTotalBytes && index > 0) { try? FileManager.default.removeItem(at: file.url) }
        }
    }

    /// Runs the analyzer with the capture's path as its only argument, directly (no shell), with a bare
    /// environment, and stops it after `timeout`.
    public static func analyze(with path: String, capture: URL, timeout: TimeInterval = 120) async -> Report {
        guard path.hasPrefix("/"), FileManager.default.isExecutableFile(atPath: path) else {
            return Report(exitCode: nil, output: "The analyzer is not an executable file: \(path)")
        }
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: path)
                process.arguments = [capture.path]
                process.environment = ["PATH": "/usr/bin:/bin"]
                let pipe = Pipe()
                process.standardOutput = pipe
                process.standardError = pipe
                process.standardInput = FileHandle.nullDevice
                do { try process.run() } catch {
                    continuation.resume(returning: Report(exitCode: nil, output: error.localizedDescription))
                    return
                }
                let pid = process.processIdentifier
                let watchdog = DispatchWorkItem { kill(pid, SIGKILL) }
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)
                var output = Data()
                // Keep draining past the limit, so a talkative analyzer is not blocked on a full pipe.
                while case let chunk = pipe.fileHandleForReading.availableData, !chunk.isEmpty {
                    if output.count < maxOutputBytes { output.append(chunk.prefix(maxOutputBytes - output.count)) }
                }
                process.waitUntilExit()
                watchdog.cancel()
                continuation.resume(returning: Report(exitCode: process.terminationStatus,
                                                      output: String(decoding: output, as: UTF8.self)))
            }
        }
    }
}
