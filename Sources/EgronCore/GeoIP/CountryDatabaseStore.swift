import Foundation

/// The country database that answers location conditions in rules. The app and the filter extension each hold one
/// and load the same file, so the verdicts the app shows agree with what the filter enforces.
public final class CountryDatabaseStore: @unchecked Sendable {
    public static let fileName = "country.mmdb"
    /// A country database is a few megabytes; anything far larger is not one.
    public static let maximumBytes = 64 * 1024 * 1024

    private let lock = NSLock()
    private let installedURL: URL?
    private var reader: MMDBReader?

    /// Whether the app should hand its database to a filter that reports `filterEpoch` (0 for none).
    public static func shouldSend(appBuild: Date?, filterEpoch: Double) -> Bool {
        guard let appBuild else { return false }
        return abs(appBuild.timeIntervalSince1970 - filterEpoch) >= 1
    }

    /// Keeps its own copy in `directory` and loads the one installed earlier.
    public init(directory: URL?) {
        installedURL = directory?.appendingPathComponent(Self.fileName)
        reader = installedURL.flatMap { try? MMDBReader(url: $0) }
    }

    /// Reads a database where it is; nothing is copied.
    public init(contentsOf url: URL?) {
        installedURL = nil
        reader = url.flatMap { try? MMDBReader(url: $0) }
    }

    public var buildDate: Date? { lock.withLock { reader?.metadata.buildEpoch } }

    public func load(contentsOf url: URL?) {
        let next = url.flatMap { try? MMDBReader(url: $0) }
        lock.withLock { reader = next }
    }

    /// Replaces the installed database with `data` if it is a readable country or city database.
    @discardableResult
    public func install(_ data: Data) -> Bool {
        guard let installedURL, !data.isEmpty, data.count <= Self.maximumBytes,
              let next = try? MMDBReader(data: data),
              ["country", "city"].contains(where: { next.metadata.databaseType.localizedCaseInsensitiveContains($0) })
        else { return false }
        do {
            try data.write(to: installedURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: installedURL.path)
        } catch {
            return false
        }
        lock.withLock { reader = next }
        return true
    }

    /// The ISO 3166 alpha-2 code of a public address, nil when unknown. Local network addresses have no country,
    /// so a rule that excludes countries never catches them.
    public func countryCode(ip: String) -> String? {
        guard let address = IPAddress(ip), !MMDBGeoIP.isNonRoutable(address),
              let reader = lock.withLock({ reader }), let record = reader.lookup(ip) else { return nil }
        return (record["country"] ?? record["registered_country"])?["iso_code"]?.stringValue
    }
}
