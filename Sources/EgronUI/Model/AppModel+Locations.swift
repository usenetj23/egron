import Foundation
import EgronCore

public enum CityDatabaseActivity: Equatable, Sendable {
    case idle
    /// Fraction downloaded so far; 1 while the file is unpacked and checked.
    case downloading(Double)
    case failed(String)
}

extension AppModel {
    /// Makes the GeoIP library swappable from Settings and the Map. Call once, before `start()`.
    public func attachGeoLibrary(_ library: GeoIPLibrary) {
        geoLibrary = library
        geoDatabase = library.info
        countryDatabaseSwapped()
    }

    /// Parses the finer outlines off the main actor. Call when the map appears; later calls do nothing.
    public func loadDetailedWorldMap() {
        guard detailedWorldMap == nil, !detailedWorldMapLoading, let url = detailedWorldMapURL else { return }
        detailedWorldMapLoading = true
        Task { [weak self] in
            let map = await Task.detached(priority: .utility) { try? WorldMap(url: url) }.value
            guard let self else { return }
            if let map, !map.isEmpty { self.detailedWorldMap = map }
            else { self.log.error("Detailed map outlines could not be loaded from \(url.lastPathComponent, privacy: .public)") }
        }
    }

    public var geoDatabaseDescription: String? {
        guard let db = geoDatabase else { return nil }
        return "\(db.databaseType), \(db.buildDate.formatted(.dateTime.month(.wide).year()))"
    }

    /// True while the database in use only knows countries, so the map cannot place cities.
    public var isCountryLevelGeoIP: Bool { geoDatabase.map { !$0.isCityLevel } ?? true }
    public var canDownloadCityDatabase: Bool { geoLibrary != nil }
    public var hasDownloadedCityDatabase: Bool { geoDatabase?.isDownloaded == true }
    public var isDownloadingCityDatabase: Bool {
        if case .downloading = cityDatabaseActivity { return true }
        return false
    }

    /// Downloads DB-IP City Lite into the GeoIP folder and switches to it. Call only from a button the user pressed:
    /// apart from the monthly update the user turned on, this is the only time Egron contacts DB-IP.
    public func downloadCityDatabase() {
        startCityDownload(onlyMonth: nil, quiet: false)
    }

    public func cancelCityDatabaseDownload() {
        cityDownload?.cancel()
        cityDownload = nil
        cityDatabaseActivity = .idle
    }

    public func removeCityDatabase() {
        guard let library = geoLibrary else { return }
        cancelCityDatabaseDownload()
        do {
            databaseSwapped(try library.removeDownloaded())
            UserDefaults.standard.removeObject(forKey: Self.installedCityMonthKey)
        } catch {
            fail("Couldn’t remove the city database", error.localizedDescription)
        }
    }

    /// Fetches this month's release when the user turned on monthly updates, the downloaded database is from an
    /// earlier month and no check ran in the last day. A release that is not out yet is tried again the next day.
    func checkCityDatabaseUpdate(now: Date = Date()) {
        guard settings.updateCityDatabaseMonthly, let db = geoDatabase, db.isDownloaded, cityDownload == nil,
              CityDatabase.isUpdateDue(installedBuild: db.buildDate, now: now),
              // A release whose build date falls in an earlier month must not be fetched again every day.
              UserDefaults.standard.string(forKey: Self.installedCityMonthKey) != CityDatabase.month(of: now) else { return }
        if let last = lastCityUpdateCheck, now.timeIntervalSince(last) < 86_400 { return }
        lastCityUpdateCheck = now
        startCityDownload(onlyMonth: CityDatabase.month(of: now), quiet: true)
    }

    private func startCityDownload(onlyMonth: String?, quiet: Bool) {
        guard let library = geoLibrary, cityDownload == nil else { return }
        let folder = library.userFolder
        if !quiet { cityDatabaseActivity = .downloading(0) }
        let progress: @Sendable (Double) -> Void = { [weak self] fraction in
            guard !quiet else { return }
            Task { @MainActor in
                guard let self, case .downloading = self.cityDatabaseActivity else { return }
                self.cityDatabaseActivity = .downloading(fraction)
            }
        }
        cityDownload = Task { [weak self] in
            do {
                let installed = try await CityDatabase.download(into: folder, onlyMonth: onlyMonth, progress: progress)
                try Task.checkCancellation()
                guard let self else { return }
                UserDefaults.standard.set(installed.month, forKey: Self.installedCityMonthKey)
                self.cityDatabaseUpdateError = nil
                self.databaseSwapped(library.reload())
            } catch is CancellationError {
                return
            } catch let error as URLError where error.code == .cancelled {
                return
            } catch CityDatabase.Failure.notPublished where quiet {
                self?.cityDatabaseActivity = .idle
            } catch {
                guard let self else { return }
                self.log.error("City database download failed: \(error.localizedDescription, privacy: .public)")
                if quiet { self.cityDatabaseUpdateError = error.localizedDescription }
                self.cityDatabaseActivity = quiet ? .idle : .failed(error.localizedDescription)
            }
            self?.cityDownload = nil
        }
    }

    /// Looks every remembered flow up again in the database now in use, so history moves from country to city
    /// (or back) without waiting for new connections. Lookups run off the main actor; only changed flows are saved.
    func refreshLocations() {
        guard let geoIP else { return }
        // With no database at all every lookup fails; keep the saved locations rather than erase them.
        if let geoLibrary, geoLibrary.info == nil { return }
        locationRefresh?.cancel()
        let addresses = flows.mapValues(\.endpoint.ip)
        locationRefresh = Task { [weak self] in
            let resolved = await Task.detached(priority: .utility) { () -> [String: GeoLocation?] in
                var cache: [String: GeoLocation?] = [:]
                return addresses.mapValues { ip in
                    if let hit = cache[ip] { return hit }
                    let geo = geoIP.lookup(ip: ip)
                    cache[ip] = geo
                    return geo
                }
            }.value
            guard let self, !Task.isCancelled else { return }
            self.applyLocations(resolved)
        }
    }

    static let installedCityMonthKey = "cityDatabaseInstalledMonth"

    private func databaseSwapped(_ info: GeoIPLibrary.Info?) {
        geoDatabase = info
        countryDatabaseSwapped()
        cityDatabaseActivity = .idle
        // City ids differ between databases; a selected city would point at nothing.
        selectedCityID = nil
        refreshLocations()
    }

    func applyLocations(_ resolved: [String: GeoLocation?]) {
        var changed = false
        for (id, geo) in resolved {
            guard var c = flows[id], c.endpoint.geo != geo else { continue }
            c.endpoint.geo = geo
            flows[id] = c
            dirtyFlowIDs.insert(id)
            changed = true
        }
        if changed { rebuildConnections() }
    }
}
