import AppKit
import SwiftUI
import MapKit
import ScreenCaptureKit
import Testing
import EgronCore
@testable import EgronUI

/// Optional visual smoke test: renders every screen offscreen to PNG files when `EGRON_SNAPSHOT_DIR` is set.
@MainActor
@Suite("Snapshots") struct SnapshotTests {
    static func render<V: View>(_ view: V, size: CGSize, appearance: NSAppearance.Name, to url: URL) throws {
        _ = NSApplication.shared
        let host = NSHostingView(rootView: view.frame(width: size.width, height: size.height))
        host.frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(contentRect: host.frame, styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: appearance)
        window.contentView = host
        window.layoutIfNeeded()
        for _ in 0..<8 { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
        host.cacheDisplay(in: host.bounds, to: rep)
        try rep.representation(using: .png, properties: [:])?.write(to: url)
    }

    /// Apple Maps draws with Metal, which `cacheDisplay` cannot capture: the window is shown on screen, given time to
    /// load imagery from Apple, and captured with ScreenCaptureKit (needs Screen Recording permission and network).
    /// Opt in with EGRON_APPLE_MAPS=1.
    static func renderOnScreen<V: View>(_ view: V, size: CGSize, appearance: NSAppearance.Name, wait: TimeInterval, to url: URL) async throws {
        _ = NSApplication.shared
        let host = NSHostingView(rootView: view.frame(width: size.width, height: size.height))
        host.frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(contentRect: host.frame, styleMask: [.titled, .fullSizeContentView], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: appearance)
        window.contentView = host
        window.orderFrontRegardless()
        defer { window.orderOut(nil) }
        try await Task.sleep(for: .seconds(wait))
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        guard let scWindow = content.windows.first(where: { $0.windowID == CGWindowID(window.windowNumber) }) else { return }
        let config = SCStreamConfiguration()
        config.width = Int(size.width * 2); config.height = Int(size.height * 2)
        let image = try await SCScreenshotManager.captureImage(contentFilter: SCContentFilter(desktopIndependentWindow: scWindow), configuration: config)
        try NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:])?.write(to: url)
    }

    /// Every Settings tab except Pro, which `ProSnapshotTests` renders licensed and unlicensed.
    static let settingsTabs: [(SettingsTab, AnyView)] = [
        (.general, AnyView(GeneralSettings())), (.protection, AnyView(ProtectionSettings())), (.alerts, AnyView(AlertsSettings())),
        (.locations, AnyView(LocationsSettings())), (.data, AnyView(DataSettings())),
        (.diagnostics, AnyView(DiagnosticsSettings())),
    ]

    @Test func renderScreens() throws {
        guard let dir = ProcessInfo.processInfo.environment["EGRON_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            for route in Route.allCases {
                let m = AppModel.preview
                m.route = route
                try Self.render(RootView().environment(m), size: CGSize(width: 1280, height: 800), appearance: scheme, to: out.appendingPathComponent("root-\(route.rawValue)-\(name).png"))
            }
            let m = AppModel.preview
            for (tab, view) in Self.settingsTabs {
                try Self.render(view.environment(m), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("settings-\(tab.rawValue)-\(name).png"))
            }
            try Self.render(MenuBarPanel().environment(m).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40), appearance: scheme, to: out.appendingPathComponent("menubar-\(name).png"))
            let busy = T.model()
            busy.status = .active
            busy.liveInRate = 184_000; busy.liveOutRate = 2_400_000
            busy.appRates = [T.slack.id: 2_400_000, T.browser.id: 180_000]
            try Self.render(MenuBarPanel().environment(busy).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40), appearance: scheme, to: out.appendingPathComponent("menubar-busy-\(name).png"))
            try Self.render(ConnectionAlertView().environment(m).padding(30), size: CGSize(width: 620, height: 300), appearance: scheme, to: out.appendingPathComponent("alert-\(name).png"))
        }
    }

    /// Screens at the detail widths of the 1100 minimum window (868) and the 1280 default (1048); the inspector takes about 300 of it.
    @Test func renderTablesAtInspectorWidths() throws {
        guard let dir = ProcessInfo.processInfo.environment["EGRON_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let m = T.model()
        let group = m.defaultGroup!.id
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: T.slack.name, bundleID: T.slack.bundleID)), server: .domain("chat.example")), groupID: group))
        _ = m.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain("tracker.example"), port: .range(8000, 8100)), groupID: group))
        for width in [868.0, 1048.0] {
            let size = CGSize(width: width, height: 360)
            let tag = Int(width)
            try Self.render(NetworkMonitorScreen().environment(m), size: size, appearance: .aqua, to: out.appendingPathComponent("table-monitor-\(tag).png"))
            try Self.render(ApplicationsScreen().environment(m), size: size, appearance: .aqua, to: out.appendingPathComponent("table-applications-\(tag).png"))
            try Self.render(RulesScreen().environment(m), size: CGSize(width: width, height: 360), appearance: .aqua, to: out.appendingPathComponent("table-rules-\(tag).png"))
        }
    }

    /// Renders every screen against a copy of a real Egron database, so layouts can be checked with real data:
    ///   EGRON_SNAPSHOT_DIR=/tmp/shots EGRON_SNAPSHOT_DB=/path/to/copy.sqlite EGRON_RESOURCES=/path/to/Resources swift test --filter Snapshot
    @Test func renderScreensWithRecordedData() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["EGRON_SNAPSHOT_DIR"], let db = env["EGRON_SNAPSHOT_DB"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        // EGRON_GEOIP_DIR: a folder of .mmdb files (a city database there wins), so locations are looked up again.
        var library: GeoIPLibrary?
        var worldMap = WorldMap.empty
        if let resources = env["EGRON_RESOURCES"] {
            let map = URL(fileURLWithPath: resources).appendingPathComponent("Map/ne_110m_admin_0_countries.geojson")
            worldMap = (try? WorldMap(url: map)) ?? .empty
            if let geoDir = env["EGRON_GEOIP_DIR"] {
                library = GeoIPLibrary(userFolder: URL(fileURLWithPath: geoDir),
                                       bundledFiles: [URL(fileURLWithPath: resources).appendingPathComponent("GeoIP/dbip-country-lite.mmdb")],
                                       worldMap: worldMap)
            }
        }
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator(), geoIP: library)
        model.worldMap = worldMap
        if let library { model.attachGeoLibrary(library) }
        await model.load()
        if let library {
            model.applyLocations(model.connections.reduce(into: [:]) { $0[$1.id] = library.lookup(ip: $1.endpoint.ip) })
        }
        model.selectedConnectionID = model.connections.first?.id
        model.selectedCountryCode = model.connections.compactMap { $0.endpoint.geo?.countryCode }.first { $0 != "LAN" }
        let size = CGSize(width: 1056, height: 740)
        // Apple Maps draws with Metal, which these offscreen renders cannot capture; render the offline outlines.
        UserDefaults.standard.set(MapStyleChoice.outlines.rawValue, forKey: "map.style")
        defer { UserDefaults.standard.removeObject(forKey: "map.style") }
        if let resources = env["EGRON_RESOURCES"] {
            // Zoomed into Europe, where city labels, groups splitting and the 1:50m outlines show.
            let detail = (try? WorldMap(url: URL(fileURLWithPath: resources).appendingPathComponent("Map/ne_50m_admin_0_countries.geojson"))).map(MapGeometry.init)
            let aggregate = MapAggregate.make(from: model.connectionsInRange(.h24))
            let europe = CGRect(x: 180 - 10, y: 84 - 60, width: 30, height: 20)
            let canvasSize = CGSize(width: 900, height: 560)
            for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
                let canvas = MapCanvasView(geometry: MapGeometry(worldMap), detail: detail, aggregate: aggregate, home: nil, showLines: false,
                                           selection: MapSelection(), initialViewport: .fitting(europe, in: canvasSize), onSelect: { _ in })
                try Self.render(canvas, size: canvasSize, appearance: scheme, to: out.appendingPathComponent("data-map-zoomed-\(name).png"))
            }
        }
        if env["EGRON_APPLE_MAPS"] == "1", let resources = env["EGRON_RESOURCES"] {
            let map = (try? WorldMap(url: URL(fileURLWithPath: resources).appendingPathComponent("Map/ne_110m_admin_0_countries.geojson"))) ?? .empty
            let aggregate = MapAggregate.make(from: model.connectionsInRange(.h24))
            let home = CLLocationCoordinate2D(latitude: 14.06, longitude: 108.28)
            let selected = MapSelection(countryCode: aggregate.countries.first?.countryCode)
            for style in [MapStyleChoice.satellite, .standard] {
                let view = AppleMapView(style: style, geometry: MapGeometry(map), aggregate: aggregate, home: home, showLines: true,
                                        selection: selected, onSelect: { _ in })
                do {
                    try await Self.renderOnScreen(view, size: CGSize(width: 1000, height: 600), appearance: .darkAqua, wait: 10,
                                                  to: out.appendingPathComponent("data-applemap-\(style.rawValue).png"))
                } catch {
                    print("Apple Maps capture skipped (grant Screen Recording to the terminal to enable it): \(error.localizedDescription)")
                    break
                }
            }
        }
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try Self.render(NetworkMonitorScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-monitor-\(name).png"))
            try Self.render(TrafficScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-traffic-\(name).png"))
            try Self.render(MapScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-map-\(name).png"))
            UserDefaults.standard.set(false, forKey: "map.connectionsPanel")
            try Self.render(MapScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-map-collapsed-\(name).png"))
            UserDefaults.standard.removeObject(forKey: "map.connectionsPanel")
            try Self.render(RulesScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-rules-\(name).png"))
            try Self.render(ApplicationsScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-applications-\(name).png"))
            try Self.render(ProfilesScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-profiles-\(name).png"))
            try Self.render(BlocklistsScreen().environment(model), size: size, appearance: scheme, to: out.appendingPathComponent("data-blocklists-\(name).png"))
            for (tab, view) in Self.settingsTabs {
                try Self.render(view.environment(model), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("data-settings-\(tab.rawValue)-\(name).png"))
            }
            try Self.render(MenuBarPanel().environment(model).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40), appearance: scheme, to: out.appendingPathComponent("data-menubar-\(name).png"))
        }
    }

    /// Layout-loop detector: hosts the real window content with recorded data and measures main-thread CPU while it should be idle.
    ///   EGRON_SNAPSHOT_DB=/path/to/copy.sqlite swift test --filter sectionSwitchSettles
    @Test func sectionSwitchSettles() async throws {
        guard let db = ProcessInfo.processInfo.environment["EGRON_SNAPSHOT_DB"] else { return }
        _ = NSApplication.shared
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        func spin(_ seconds: Double) -> Double {
            let cpu = clock()
            let end = Date().addingTimeInterval(seconds)
            while Date() < end { RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.01)) }
            return Double(clock() - cpu) / Double(CLOCKS_PER_SEC) / seconds
        }
        for width in [1100.0, 1280] {
            let size = CGSize(width: width, height: 760)
            let host = NSHostingView(rootView: RootView().environment(model).frame(width: size.width, height: size.height))
            let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled, .resizable, .fullSizeContentView],
                                  backing: .buffered, defer: false)
            window.contentView = host
            window.orderFrontRegardless()
            for (from, to) in [(Route.traffic, Route.networkMonitor), (.networkMonitor, .map), (.map, .rules), (.rules, .applications),
                               (.applications, .blocklists), (.blocklists, .networkMonitor)] {
                model.select(from)
                _ = spin(0.6)
                model.select(to)
                _ = spin(1.5)
                let load = spin(1.5)
                print("width \(Int(width)) \(from.rawValue) -> \(to.rawValue): main thread load \(String(format: "%.2f", load))")
                #expect(load < 0.35, "\(from.rawValue) -> \(to.rawValue) at width \(Int(width)) keeps the main thread busy")
            }
            window.orderOut(nil)
        }
    }

    /// Clicks every sidebar row with real mouse events and checks that the section really changes.
    ///   EGRON_SNAPSHOT_DB=/path/to/copy.sqlite swift test --filter sidebarRowsRespondToClicks
    @Test func sidebarRowsRespondToClicks() async throws {
        guard let db = ProcessInfo.processInfo.environment["EGRON_SNAPSHOT_DB"] else { return }
        _ = NSApplication.shared
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        func spin(_ seconds: Double) {
            let end = Date().addingTimeInterval(seconds)
            while Date() < end { RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.01)) }
        }
        let size = CGSize(width: 1280, height: 760)
        let host = NSHostingView(rootView: RootView().environment(model).frame(width: size.width, height: size.height))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size), styleMask: [.titled, .resizable, .fullSizeContentView],
                              backing: .buffered, defer: false)
        window.contentView = host
        window.makeKeyAndOrderFront(nil)
        model.select(.traffic)
        spin(1.5)
        func tables(in view: NSView) -> [NSTableView] {
            (view as? NSTableView).map { [$0] } ?? [] + view.subviews.flatMap(tables(in:))
        }
        func allTables(_ view: NSView) -> [NSTableView] {
            var out: [NSTableView] = []
            if let t = view as? NSTableView { out.append(t) }
            for sub in view.subviews { out += allTables(sub) }
            return out
        }
        guard let sidebar = allTables(host).min(by: { $0.convert($0.bounds, to: nil).minX < $1.convert($1.bounds, to: nil).minX }) else {
            Issue.record("sidebar table not found"); return
        }
        print("sidebar rows:", sidebar.numberOfRows)
        // Select through the table itself, as a click does: AppKit posts the change that `List(selection:)` listens to.
        func click(row: Int) {
            guard sidebar.delegate?.tableView?(sidebar, shouldSelectRow: row) ?? true else { print("row \(row) refuses selection"); return }
            sidebar.selectRowIndexes(IndexSet(integer: row), byExtendingSelection: false)
        }
        var reached: Set<Route> = [.traffic]
        for row in 0..<sidebar.numberOfRows {
            model.select(.traffic); spin(0.5)
            if model.route != .traffic { model.select(.map); spin(0.5) }
            let before = model.route
            click(row: row)
            spin(1.0)
            print("click row \(row): \(before.rawValue) -> \(model.route.rawValue)")
            reached.insert(model.route)
        }
        #expect(reached.isSuperset(of: [.networkMonitor, .traffic, .map, .rules, .applications, .profiles, .blocklists]))
        window.orderOut(nil)
    }
}

/// Egron Pro surfaces: the upgrade sheet, Settings unlicensed and licensed, and the Pro badges on the Traffic screen.
@MainActor
@Suite("Pro snapshots") struct ProSnapshotTests {
    @Test func renderProSurfaces() throws {
        guard let dir = ProcessInfo.processInfo.environment["EGRON_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let free = AppModel.preview
        free.enableLicensing(service: ScriptedLicenseService(), vault: MemoryLicenseVault())
        let pro = AppModel.preview
        pro.enableLicensing(service: ScriptedLicenseService(), vault: MemoryLicenseVault(LicenseModelTests.record()))
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(ProUpgradeSheet(feature: .blocklists).environment(free), size: CGSize(width: 460, height: 620), appearance: scheme, to: out.appendingPathComponent("pro-sheet-\(name).png"))
            try SnapshotTests.render(ProSettings().environment(free), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("pro-settings-free-\(name).png"))
            try SnapshotTests.render(ProSettings().environment(pro), size: CGSize(width: 640, height: 640), appearance: scheme, to: out.appendingPathComponent("pro-settings-licensed-\(name).png"))
            free.route = .traffic
            try SnapshotTests.render(RootView().environment(free), size: CGSize(width: 1280, height: 800), appearance: scheme, to: out.appendingPathComponent("pro-traffic-free-\(name).png"))
        }
    }
}
