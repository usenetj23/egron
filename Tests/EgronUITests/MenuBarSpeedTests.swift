import AppKit
import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("Menu bar item") struct MenuBarSpeedTests {
    private let history = (0..<40).map { RatePoint(received: Double($0) * 1_000, sent: Double($0) * 100) }

    private func image(_ style: MenuBarItemStyle, received: Double = 0, sent: Double = 0, blocked: Int = 0,
                       locked: Bool = false) -> NSImage? {
        MenuBarItemImage.image(style: style, state: MenuBarItemState(history: history, received: received, sent: sent,
                                                                    mode: .alert, paused: false, locked: locked, blocked: blocked))
    }

    @Test func historyIsRecordedOnlyWhileAGraphIsDrawnAndKeepsThirtySeconds() {
        let m = AppModel.preview
        m.settings.menuBarItem = MenuBarItemStyle(speed: true)
        m.secondTick(1)
        #expect(m.speedHistory.isEmpty, "the numbers alone need no history")

        m.settings.menuBarItem.graph = .bars
        for n in 0..<40 {
            m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: UInt64(n), bytesOut: 1))
            m.secondTick(n)
        }
        #expect(m.speedHistory.count == MenuBarItemImage.historyLength)
        #expect(m.speedHistory.last?.received == m.liveInRate)

        m.settings.menuBarItem.graph = .none
        m.secondTick(41)
        #expect(m.speedHistory.isEmpty)
    }

    @Test func ratesDropToZeroWhenTrafficStops() {
        let m = AppModel.preview
        m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 4_000, bytesOut: 100))
        m.secondTick(1)
        #expect(m.liveInRate > 0 && m.liveOutRate > 0)
        m.secondTick(2)
        #expect(m.liveInRate == 0 && m.liveOutRate == 0)
    }

    @Test func plainStyleKeepsTheTemplateMark() {
        #expect(image(MenuBarItemStyle()) == nil)
        #expect(image(MenuBarItemStyle(), locked: true) != nil)
    }

    @Test(arguments: [
        MenuBarItemStyle(speed: true), MenuBarItemStyle(graph: .bars), MenuBarItemStyle(graph: .line),
        MenuBarItemStyle(mode: true), MenuBarItemStyle(blocked: true),
        MenuBarItemStyle(speed: true, graph: .bars, mode: true, blocked: true),
    ])
    func widthDoesNotFollowTheNumbers(style: MenuBarItemStyle) throws {
        let quiet = try #require(image(style))
        let busy = try #require(image(style, received: 999_000_000, sent: 99_900, blocked: 100_000))
        #expect(quiet.size == busy.size)
        #expect(quiet.size.height <= 22)
    }

    @Test func eachPartAddsWidth() throws {
        let speed = try #require(image(MenuBarItemStyle(speed: true)))
        let graph = try #require(image(MenuBarItemStyle(speed: true, graph: .bars)))
        let all = try #require(image(MenuBarItemStyle(speed: true, graph: .bars, mode: true)))
        #expect(speed.size.width < graph.size.width && graph.size.width < all.size.width)
    }

    @Test func accessibilityTextSaysWhatIsShownAndAlwaysSaysLockdown() {
        let state = MenuBarItemState(history: [], received: 1_200_000, sent: 85_000, mode: .silentAllow, paused: true,
                                     locked: true, blocked: 3)
        let all = MenuBarItemImage.accessibilityText(style: MenuBarItemStyle(speed: true, mode: true, blocked: true), state: state)
        #expect(all == "Egron, lockdown is on, protection paused, Silent Allow, upload 85 KB/s, download 1.2 MB/s, 3 blocked in the last 5 minutes")
        let plain = MenuBarItemImage.accessibilityText(style: MenuBarItemStyle(), state: state)
        #expect(plain == "Egron, lockdown is on, protection paused")
    }

    @Test func itemIsPlainByDefaultAndSurvivesEncoding() throws {
        var settings = AppSettings()
        #expect(settings.menuBarItem == MenuBarItemStyle())
        settings.menuBarItem = MenuBarItemStyle(speed: true, graph: .line, mode: true, blocked: true)
        let decoded = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        #expect(decoded.menuBarItem == settings.menuBarItem)
    }

    @Test(arguments: [
        (#"{"menuBarDisplay":"rates"}"#, MenuBarItemStyle(speed: true)),
        (#"{"menuBarDisplay":"blocked"}"#, MenuBarItemStyle(blocked: true)),
        (#"{"menuBarDisplay":"icon"}"#, MenuBarItemStyle()),
        (#"{"showNetworkSpeed":true}"#, MenuBarItemStyle(speed: true)),
    ])
    func earlierSettingsCarryOver(json: String, style: MenuBarItemStyle) throws {
        #expect(try JSONDecoder().decode(AppSettings.self, from: Data(json.utf8)).menuBarItem == style)
    }
}
