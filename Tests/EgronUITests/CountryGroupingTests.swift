import AppKit
import SwiftUI
import Testing
@testable import EgronCore
@testable import EgronUI

/// Table cells do not reliably inherit the environment, so a cell that reads the model must be handed it.
@MainActor @Suite("Network monitor grouped by country") struct CountryGroupingTests {
    @Test func showsCountryRowsWithoutCrashing() async throws {
        _ = NSApplication.shared
        let model = AppModel.preview
        let codes = ["US", "PL", "DE", "FR", "GB", "NL", "IE", "SE", "JP", "SG", "CH", "ES", "IT", "NO", "FI", "AT", "BE", "DK", "CA", "AU", "BR", "IN", "KR", "ZA"]
        var count = 0
        func feed(_ n: Int) {
            for _ in 0..<n {
                count += 1
                var endpoint = Endpoint(host: "host\(count).example.com", ip: "203.0.113.\(count % 250)", port: 443, transport: .tcp)
                let code = codes[count % codes.count]
                if count % 11 != 0 { endpoint.geo = GeoLocation(country: "Country \(code)", countryCode: code, latitude: 1, longitude: 1) }
                model.handle(.opened(Connection(app: AppIdentity(name: "App\(count % 5)", path: "/Applications/App\(count % 5).app",
                                                                signing: CodeSigning(kind: .unsigned)),
                                                endpoint: endpoint,
                                                verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))))
            }
        }
        feed(60)
        model.route = .networkMonitor

        let host = NSHostingView(rootView: RootView().environment(model))
        host.frame = NSRect(x: 0, y: 0, width: 1100, height: 640)
        let window = NSWindow(contentRect: host.frame, styleMask: [.titled], backing: .buffered, defer: false)
        window.contentView = host
        window.orderFrontRegardless()
        defer { window.orderOut(nil) }
        func pump() async throws {
            for _ in 0..<6 {
                window.layoutIfNeeded()
                try await Task.sleep(for: .milliseconds(80))
            }
        }
        func table(in view: NSView) -> NSOutlineView? {
            (view as? NSOutlineView).flatMap { $0.numberOfColumns > 3 ? $0 : nil } ?? view.subviews.lazy.compactMap { table(in: $0) }.first
        }
        for round in 0..<2 {
            for grouping in [ConnectionGrouping.apps, .countries, .domains, .countries] {
                model.monitorGrouping = grouping
                try await pump()
                if let list = table(in: host) {
                    if round > 0 { list.expandItem(nil, expandChildren: true) }
                    for row in stride(from: 0, to: list.numberOfRows, by: 7) { list.scrollRowToVisible(row); window.layoutIfNeeded() }
                    list.scrollRowToVisible(max(0, list.numberOfRows - 1))
                } else {
                    Issue.record("no table")
                }
                feed(15)
                try await pump()
            }
        }
        #expect(model.connections.count > 60)
    }
}
