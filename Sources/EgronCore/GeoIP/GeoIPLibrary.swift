import Foundation

/// The GeoIP database in use, swappable while the app runs. Databases in the user folder
/// (`~/Library/Application Support/Egron/GeoIP`) are preferred over bundled ones, city level over country level,
/// and among city databases the newest build wins.
public final class GeoIPLibrary: GeoIPResolving, @unchecked Sendable {
    public struct Info: Sendable, Equatable {
        public var databaseType: String
        public var buildDate: Date
        public var isCityLevel: Bool
        public var url: URL
        /// The file Egron downloaded itself (DB-IP City Lite), which it may update or remove.
        public var isDownloaded: Bool
    }

    public let userFolder: URL
    private let bundledFiles: [URL]
    private let worldMap: WorldMap
    private let lock = NSLock()
    private var current: (geo: MMDBGeoIP, info: Info)?
    private var country: URL?
    private var owners: URL?

    public init(userFolder: URL, bundledFiles: [URL], worldMap: WorldMap) {
        self.userFolder = userFolder
        self.bundledFiles = bundledFiles
        self.worldMap = worldMap
        reload()
    }

    public var info: Info? { lock.withLock { current?.info } }

    /// The newest country-level database, the one location rules are evaluated with.
    public var countryDatabaseURL: URL? { lock.withLock { country } }
    /// The network owner (ASN) database, which answers no locations.
    public var ownerDatabaseURL: URL? { lock.withLock { owners } }

    public var downloadedFileURL: URL { userFolder.appendingPathComponent(CityDatabase.fileName) }

    public func lookup(ip: String) -> GeoLocation? {
        let geo = lock.withLock { current?.geo }
        return geo?.lookup(ip: ip)
    }

    /// Re-reads the folders and switches to the best database. Returns what is now in use.
    @discardableResult
    public func reload() -> Info? {
        let userFiles = ((try? FileManager.default.contentsOfDirectory(at: userFolder, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension.lowercased() == "mmdb" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        let downloaded = downloadedFileURL.standardizedFileURL
        var loaded: [(geo: MMDBGeoIP, info: Info)] = []
        var newestOwners: URL?
        for url in userFiles + bundledFiles {
            guard let geo = try? MMDBGeoIP(databaseURL: url, worldMap: worldMap) else { continue }
            if geo.databaseType.localizedCaseInsensitiveContains("asn") { newestOwners = url; continue }
            loaded.append((geo, Info(databaseType: geo.databaseType, buildDate: geo.buildDate, isCityLevel: geo.isCityLevel,
                                     url: url, isDownloaded: url.standardizedFileURL == downloaded)))
        }
        let best = loaded.filter(\.info.isCityLevel).max { $0.info.buildDate < $1.info.buildDate } ?? loaded.first
        let newestCountry = loaded.filter { !$0.info.isCityLevel }.max { $0.info.buildDate < $1.info.buildDate }
        lock.withLock { current = best; country = newestCountry?.info.url; owners = newestOwners }
        return best?.info
    }

    /// Deletes the downloaded city database and falls back to the next best one.
    @discardableResult
    public func removeDownloaded() throws -> Info? {
        if FileManager.default.fileExists(atPath: downloadedFileURL.path) {
            try FileManager.default.removeItem(at: downloadedFileURL)
        }
        return reload()
    }
}
