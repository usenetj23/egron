import AppKit
import SwiftUI
import Testing
import EgronCore
@testable import EgronUI

/// Repro for the "double-click title bar / drag window edge = crash" reports:
/// AttributeGraph precondition "setting value during update" while
/// NSHostingView.layout runs. Hosts the real RootView, feeds live connection
/// events like the observer backend does, and drives window zoom + live
/// resize across each screen.
@MainActor
@Test("window zoom and live resize survive on every screen under live traffic")
func windowZoomResizeSurvives() async throws {
    let model = AppModel.preview
    let hosting = NSHostingView(rootView: AnyView(RootView().environment(model)))
    let window = NSWindow(contentRect: NSRect(x: 60, y: 60, width: 1180, height: 720),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
    window.contentView = hosting
    window.makeKeyAndOrderFront(nil)

    func pump(_ seconds: Double) {
        let end = Date().addingTimeInterval(seconds)
        while Date() < end { RunLoop.main.run(until: Date().addingTimeInterval(0.03)) }
    }

    func feed(_ model: AppModel, _ i: Int) {
        let host = "host\(i % 25).example.com"
        var endpoint = Endpoint(host: host, ip: "203.0.\(i % 200).\(i % 97)", port: UInt16(443 + i % 4), transport: .tcp)
        endpoint.geo = GeoLocation(country: "US", countryCode: "US", latitude: 1, longitude: 1)
        let app = AppIdentity(name: "App\(i % 6)", path: "/Applications/App\(i % 6).app", signing: CodeSigning(kind: .unsigned))
        let verdict = i % 7 == 0
            ? Verdict(action: .deny, source: .incomingDefault, reason: "test")
            : Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
        let c = Connection(app: app, endpoint: endpoint, bytesSent: UInt64(1000 + i),
                           bytesReceived: UInt64(9000), verdict: verdict)
        model.handle(.opened(c))
        model.handle(.traffic(id: c.id, bytesSent: UInt64(i % 500), bytesReceived: UInt64(i % 700), at: Date()))
    }

    // Live feed: ~3 events every 66 ms, like a busy observer backend.
    var i = 0
    let feedTask = Task { @MainActor in
        while !Task.isCancelled {
            for _ in 0..<3 { i += 1; feed(model, i) }
            try? await Task.sleep(for: .milliseconds(66))
        }
    }

    let routes: [Route] = [.networkMonitor, .traffic, .map, .alerts, .rules]
    for route in routes {
        model.route = route
        pump(2.0)                       // let views + timers + feed settle in
        window.zoom(nil)                // title-bar double-click
        pump(0.8)
        let base = window.frame
        for k in 1...12 {
            let f = NSRect(x: base.origin.x, y: base.origin.y,
                           width: base.width + CGFloat(k) * 40,
                           height: base.height + CGFloat(k) * 25)
            window.setFrame(f, display: true, animate: false)
            pump(0.15)
        }
        window.setFrame(base, display: true, animate: true)
        pump(0.8)
        window.zoom(nil)
        pump(0.6)
    }
    feedTask.cancel()
    #expect(true) // reaching this line means nothing aborted
}
