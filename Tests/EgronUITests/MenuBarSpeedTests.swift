import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("Menu bar network speed") struct MenuBarSpeedTests {
    @Test func historyIsRecordedOnlyWhileShownAndKeepsThirtySeconds() {
        let m = AppModel.preview
        m.secondTick(1)
        #expect(m.speedHistory.isEmpty)

        m.settings.menuBarDisplay = .rates
        for n in 0..<40 {
            m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: UInt64(n), bytesOut: 1))
            m.secondTick(n)
        }
        #expect(m.speedHistory.count == MenuBarSpeedImage.historyLength)
        #expect(m.speedHistory.last?.received == m.liveInRate)

        m.settings.menuBarDisplay = .icon
        m.secondTick(41)
        #expect(m.speedHistory.isEmpty)
    }

    @Test func widthNeverChanges() {
        let rates: [Double] = [0, 999, 85_000, 1_200_000, 99_900_000, 4e12]
        let widths = Set(OperatingMode.allCases.flatMap { mode in
            rates.map { MenuBarSpeedImage.image(history: [], received: $0, sent: $0, mode: mode, paused: false).size.width }
        })
        #expect(widths == [MenuBarSpeedImage.width])
    }

    @Test func accessibilityNamesModeAndBothDirections() {
        let text = MenuBarSpeedImage.accessibilityText(received: 1_200_000, sent: 85_000, mode: .silentDeny, paused: true)
        #expect(text == "Egron, Silent Deny, protection paused, upload 85 KB/s, download 1.2 MB/s")
    }

    @Test func settingIsOffByDefaultAndSurvivesEncoding() throws {
        var settings = AppSettings()
        #expect(settings.menuBarDisplay == .icon)

        settings.menuBarDisplay = .rates
        let data = try JSONEncoder().encode(settings)
        let decoded = try JSONDecoder().decode(AppSettings.self, from: data)
        #expect(decoded.menuBarDisplay == .rates)
    }

    @Test func theEarlierSpeedSwitchBecomesTheRatesDisplay() throws {
        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"showNetworkSpeed":true}"#.utf8))
        #expect(decoded.menuBarDisplay == .rates)
    }
}
