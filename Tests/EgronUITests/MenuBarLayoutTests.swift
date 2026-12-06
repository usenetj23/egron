import AppKit
import SwiftUI
import Testing
import EgronCore
@testable import EgronUI

/// The menu bar panel must not "pop": one size whatever the status, mode, profile or amount of data.
@MainActor
@Suite("Menu bar layout") struct MenuBarLayoutTests {
    private func size(of model: AppModel) -> CGSize {
        _ = NSApplication.shared
        let host = NSHostingView(rootView: MenuBarPanel().environment(model))
        host.layoutSubtreeIfNeeded()
        return host.fittingSize
    }

    private func busyModel() -> AppModel {
        let m = AppModel.preview
        let apps = (1...6).map { AppIdentity(name: "App \($0)", bundleID: "com.example.app\($0)", path: "/Applications/App\($0).app/Contents/MacOS/App", signing: .apple) }
        for (i, app) in apps.enumerated() {
            m.handle(.opened(T.flow(app, host: "host\(i).example", ip: "203.0.113.\(i + 1)", action: i % 2 == 0 ? .deny : .allow)))
            m.ledger.record(app: app, at: Date(), bytesIn: UInt64(1_000 * (i + 1)), bytesOut: 500)
        }
        m.refreshConnections()
        return m
    }

    @Test func sizeIsTheMetricsSizeWhenEmpty() {
        let s = size(of: AppModel.preview)
        #expect(s.width == MenuBarMetrics.width && s.height == MenuBarMetrics.height)
    }

    @Test func sizeDoesNotDependOnData() {
        let empty = size(of: AppModel.preview)
        let busy = busyModel()
        #expect(!busy.recentlyDenied().isEmpty)
        #expect(size(of: busy) == empty)
    }

    @Test func sizeDoesNotDependOnStatusOrMode() {
        let m = busyModel()
        let reference = size(of: m)
        let statuses: [FilterStatus] = [.active, .off, .monitoringOnly, .unavailable(reason: "Filter extension not installed"),
                                        .unavailable(reason: "The system extension was blocked and must be approved in System Settings before Egron can filter")]
        for status in statuses {
            for enabled in [true, false] {
                for mode in OperatingMode.allCases {
                    m.status = status
                    m.filterEnabled = enabled
                    m.mode = mode
                    #expect(size(of: m) == reference)
                }
            }
        }
    }

    @Test func protectionOffIsNeverReportedAsActive() {
        let m = AppModel.preview
        m.status = .active
        m.filterEnabled = false
        #expect(m.menuBarStatusText == "Protection is off")
        m.filterEnabled = true
        #expect(m.menuBarStatusText == "Filter active, Alert Mode")
    }

    @Test func userVisibleStringsHaveNoDashOrMiddleDot() {
        let m = busyModel()
        let samples = [m.monitorSummary, m.statusSubtitle, m.menuBarStatusText, m.statusText,
                       FilterStatus.off.text, FilterStatus.monitoringOnly.text, FilterStatus.unavailable(reason: "x").text,
                       PortMatcher.range(8000, 8100).title, Formatting.relativeTime(from: nil), Formatting.shortDate(nil)]
        let banned: Set<UInt32> = [0x2014, 0x2013, 0xB7, 0x2022]   // em dash, en dash, middle dot, bullet
        for text in samples { #expect(!text.unicodeScalars.contains { banned.contains($0.value) }, "\(text)") }
    }
}
