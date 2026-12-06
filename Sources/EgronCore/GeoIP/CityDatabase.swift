import Foundation

/// DB-IP City Lite (CC BY 4.0): a free city-level database published on the first of every month as
/// `dbip-city-lite-YYYY-MM.mmdb.gz`. Egron fetches it only when the user asks, or monthly when they turned that on.
public enum CityDatabase {
    /// DB-IP publishes both levels the same way. The country one is small enough to hand to the filter extension.
    public enum Edition: String, Sendable {
        case city, country, asn
        public var fileName: String { "dbip-\(rawValue)-lite.mmdb" }
    }

    /// Installed under this name in the user GeoIP folder, replacing the previous month's.
    public static let fileName = "dbip-city-lite.mmdb"
    public static let host = "download.db-ip.com"

    /// The release month of `date` in UTC, as DB-IP names it ("2026-11").
    public static func month(of date: Date) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let c = calendar.dateComponents([.year, .month], from: date)
        return String(format: "%04d-%02d", c.year ?? 1970, c.month ?? 1)
    }

    public static func url(month: String, edition: Edition = .city) -> URL {
        URL(string: "https://\(host)/free/dbip-\(edition.rawValue)-lite-\(month).mmdb.gz")!
    }

    /// The months to try, newest first: this month's file appears some hours into the first day.
    public static func candidateMonths(now: Date) -> [String] {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let previous = calendar.date(byAdding: .month, value: -1, to: now) ?? now
        return [month(of: now), month(of: previous)]
    }

    /// Whether a newer release than one built at `buildDate` can exist at `now`.
    public static func isUpdateDue(installedBuild buildDate: Date, now: Date) -> Bool {
        month(of: buildDate) < month(of: now)
    }

    public enum Failure: Error, Equatable, Sendable, LocalizedError {
        case notPublished
        case http(Int)
        case notCityLevel(String)

        public var errorDescription: String? {
            switch self {
            case .notPublished: "DB-IP has not published a database for this month or last month."
            case .http(let code): "The download server answered with status \(code)."
            case .notCityLevel(let type): "The downloaded file is a \(type) database, not a city database."
            }
        }
    }

    /// Downloads the newest release (this month, else last month), unpacks it, checks it is a readable city
    /// database and moves it into `folder` as `fileName`. Returns the installed file and its release month. Pass `onlyMonth` to fetch
    /// one release and nothing older (a monthly update must not re-download the release already installed).
    public static func download(into folder: URL, edition: Edition = .city, now: Date = Date(), onlyMonth: String? = nil,
                                progress: @escaping @Sendable (Double) -> Void = { _ in }) async throws -> (url: URL, month: String) {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let months = onlyMonth.map { [$0] } ?? candidateMonths(now: now)
        for month in months {
            let (archive, status) = try await fetch(url(month: month, edition: edition), progress: progress)
            defer { try? FileManager.default.removeItem(at: archive) }
            if status == 404 { continue }
            guard (200..<300).contains(status) else { throw Failure.http(status) }
            return (try install(archive: archive, into: folder, edition: edition), month)
        }
        throw Failure.notPublished
    }

    /// Unpacks a downloaded `.mmdb.gz`, validates it and atomically replaces `folder/fileName`.
    public static func install(archive: URL, into folder: URL, edition: Edition = .city) throws -> URL {
        let staging = folder.appendingPathComponent(".\(edition.fileName).\(UUID().uuidString).partial")
        defer { try? FileManager.default.removeItem(at: staging) }
        try Gunzip.decompress(archive, to: staging)
        let type = try MMDBReader(url: staging).metadata.databaseType
        guard type.localizedCaseInsensitiveContains(edition.rawValue) else { throw Failure.notCityLevel(type) }
        let target = folder.appendingPathComponent(edition.fileName)
        if FileManager.default.fileExists(atPath: target.path) {
            _ = try FileManager.default.replaceItemAt(target, withItemAt: staging)
        } else {
            try FileManager.default.moveItem(at: staging, to: target)
        }
        return target
    }

    /// A download task with its own session: the async `URLSession.download(from:delegate:)` never reports progress.
    private static func fetch(_ url: URL, progress: @escaping @Sendable (Double) -> Void) async throws -> (URL, Int) {
        let delegate = DownloadDelegate(progress)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 60
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let task = session.downloadTask(with: url)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(continuation)
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    /// Reports whole percents only, so the UI is not flooded with one update per network read.
    private final class DownloadDelegate: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
        private let report: @Sendable (Double) -> Void
        private let lock = NSLock()
        private var lastPercent = -1
        private var continuation: CheckedContinuation<(URL, Int), Error>?
        private var result: (URL, Int)?

        init(_ report: @escaping @Sendable (Double) -> Void) { self.report = report }

        func start(_ continuation: CheckedContinuation<(URL, Int), Error>) { lock.withLock { self.continuation = continuation } }

        func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData bytesWritten: Int64,
                        totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64) {
            guard totalBytesExpectedToWrite > 0 else { return }
            let fraction = Double(totalBytesWritten) / Double(totalBytesExpectedToWrite)
            let percent = Int(fraction * 100)
            let changed = lock.withLock { () -> Bool in
                guard percent != lastPercent else { return false }
                lastPercent = percent
                return true
            }
            if changed { report(fraction) }
        }

        /// `location` is deleted when this returns, so the file is moved to a name this code owns.
        func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
            let kept = FileManager.default.temporaryDirectory.appendingPathComponent("egron-\(UUID().uuidString).mmdb.gz")
            let status = (downloadTask.response as? HTTPURLResponse)?.statusCode ?? 0
            do {
                try FileManager.default.moveItem(at: location, to: kept)
                lock.withLock { result = (kept, status) }
            } catch {
                finish(.failure(error))
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            if let error { return finish(.failure(error)) }
            guard let result = lock.withLock({ result }) else { return finish(.failure(URLError(.cannotCreateFile))) }
            finish(.success(result))
        }

        private func finish(_ outcome: Result<(URL, Int), Error>) {
            let continuation = lock.withLock { () -> CheckedContinuation<(URL, Int), Error>? in
                defer { self.continuation = nil }
                return self.continuation
            }
            continuation?.resume(with: outcome)
        }
    }
}
