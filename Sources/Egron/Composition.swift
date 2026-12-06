import AppKit
import EgronCore
import EgronUI

/// Builds the app's object graph.
@MainActor
enum Composition {
    struct Parts {
        var model: AppModel
        var observer: SystemObserverBackend
    }

    static func make() -> Parts {
        installPublicSuffixList()
        let worldMap = loadWorldMap()
        let geo = loadGeoIP(worldMap: worldMap)
        let observer = SystemObserverBackend()
        let queue = AlertQueue()
        // Read-only observation stands in until the filter extension is installed and approved.
        let filterExtension = NetworkExtensionBackend()
        let backend = FailoverBackend(primary: filterExtension, fallback: observer)
        // The app evaluates location rules with the same country database it hands the filter.
        let countries = CountryDatabaseStore(contentsOf: geo.countryDatabaseURL)
        let evaluator = CachedRuleEvaluator(countryLookup: { countries.countryCode(ip: $0) })
        let model = AppModel.live(backend: backend, evaluator: evaluator, geoIP: geo, alertQueue: queue)
        queue.onOverflow = { [weak model] alert in model?.alertQueueOverflowed(alert) }
        if LicenseEdition.isOfficialBuild() {
            model.enableLicensing(service: PolarLicenseService(), vault: KeychainLicenseVault())
            #if canImport(Sparkle)
            // Builds signed by another team would be replaced by the official build, so only official ones update.
            model.softwareUpdater = SparkleUpdater()
            #endif
        }
        model.worldMap = worldMap
        model.trackerCatalog = loadTrackerCatalog()
        model.countryFlags = CountryFlagLibrary(url: files(in: "Flags", withExtension: "json", roots: resourceRoots).first { $0.lastPathComponent == "flags.json" })
        // Natural Earth 1:50m, drawn once the map is zoomed in; parsed only when the map is first shown.
        model.detailedWorldMapURL = mapFiles(scale: "50m").first
        model.attachGeoLibrary(geo)
        model.auditLog = AuditLog(url: Store.defaultURL().deletingLastPathComponent().appendingPathComponent("audit.jsonl"))
        model.detonationFolder = Store.defaultURL().deletingLastPathComponent().appendingPathComponent("detonation", isDirectory: true)
        model.controlSocketPath = ControlClient.defaultPath
        model.onDNSProxyChanged = { [weak model] settings in
            filterExtension.setDNSProxy(settings) { state in
                Task { @MainActor in model?.setDNSProxyState(state) }
            }
        }
        filterExtension.observeHealth { [weak model] health in
            Task { @MainActor in model?.extensionHealth = health }
        }
        model.resyncFilter = { filterExtension.resync() }
        model.onCountryDatabaseChanged = { url in
            countries.load(contentsOf: url)
            filterExtension.setCountryDatabase(url)
        }
        // The fallback for "You" on the map: the system region's country, found offline. Settings can use
        // Location Services or a pinned spot instead.
        if let region = Locale.current.region?.identifier, let country = worldMap.country(code: region) {
            model.setRegionHomeLocation(GeoLocation(country: country.name, countryCode: country.code,
                                              latitude: country.labelPoint.latitude, longitude: country.labelPoint.longitude))
        }
        model.onSettingsChanged = { settings in
            Task { await observer.setReverseDNS(settings.resolveHostNames) }
        }
        removeUntilQuitRulesWhenAppsQuit(model: model)
        return Parts(model: model, observer: observer)
    }

    /// Ends "Until Quit" rules as soon as an app with a user interface quits. Every other process (command-line
    /// tools, daemons) is covered by `AppModel`'s process exit watcher.
    private static func removeUntilQuitRulesWhenAppsQuit(model: AppModel) {
        _ = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didTerminateApplicationNotification, object: nil, queue: .main
        ) { [weak model] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else { return }
            let ids = [app.bundleIdentifier, app.executableURL?.path].compactMap { $0 }
            MainActor.assumeIsolated {
                for id in ids { model?.appDidQuit(appID: id) }
            }
        }
    }

    // MARK: - Resources

    /// The app bundle's resources, then, for `swift run`, the nearest `Resources` folder above the executable.
    private static var resourceRoots: [URL] {
        var roots: [URL] = []
        if let url = Bundle.main.resourceURL { roots.append(url) }
        var dir = Bundle.main.bundleURL
        for _ in 0..<6 {
            dir.deleteLastPathComponent()
            let candidate = dir.appendingPathComponent("Resources", isDirectory: true)
            if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("Map").path) { roots.append(candidate) }
        }
        return roots
    }

    private static func files(in folder: String, withExtension ext: String, roots: [URL]) -> [URL] {
        roots.flatMap { root -> [URL] in
            // Xcode copies resources flat; the source tree keeps sub-folders.
            let dirs = [root.appendingPathComponent(folder, isDirectory: true), root]
            let items = dirs.flatMap { (try? FileManager.default.contentsOfDirectory(at: $0, includingPropertiesForKeys: nil)) ?? [] }
            return items.filter { $0.pathExtension.lowercased() == ext }.sorted { $0.lastPathComponent < $1.lastPathComponent }
        }
    }

    /// Installs the bundled Public Suffix List used for "any server in" rules and domain grouping.
    private static func installPublicSuffixList() {
        for url in files(in: "Domains", withExtension: "dat", roots: resourceRoots) {
            if let list = try? PublicSuffixList(url: url), !list.isEmpty { DomainName.install(publicSuffixList: list); return }
        }
    }

    /// The known trackers (Exodus Privacy, ODbL) behind the built-in Known Trackers list and the Trackers report.
    private static func loadTrackerCatalog() -> TrackerCatalog {
        for url in files(in: "Trackers", withExtension: "json", roots: resourceRoots) where url.lastPathComponent == "trackers.json" {
            if let catalog = try? TrackerCatalog(url: url), !catalog.isEmpty { return catalog }
        }
        return .empty
    }

    /// Natural Earth 1:110m outlines, used for the world view and lookups.
    private static func loadWorldMap() -> WorldMap {
        for url in mapFiles(scale: "110m") {
            if let map = try? WorldMap(url: url), !map.isEmpty { return map }
        }
        return .empty
    }

    private static func mapFiles(scale: String) -> [URL] {
        files(in: "Map", withExtension: "geojson", roots: resourceRoots).filter { $0.lastPathComponent.contains("_\(scale)_") }
    }

    /// Databases in `~/Library/Application Support/Egron/GeoIP` (downloaded or the user's own) win over the
    /// bundled country database; see `GeoIPLibrary`.
    private static func loadGeoIP(worldMap: WorldMap) -> GeoIPLibrary {
        let userDir = Store.defaultURL().deletingLastPathComponent().appendingPathComponent("GeoIP", isDirectory: true)
        return GeoIPLibrary(userFolder: userDir, bundledFiles: files(in: "GeoIP", withExtension: "mmdb", roots: resourceRoots),
                            worldMap: worldMap)
    }
}
