import Foundation
import Testing
import EgronCore
@testable import EgronUI

/// The LAN map's model layer: trust state, persistence of the baseline, and Bonjour-only devices.
@MainActor
@Suite("LAN model") struct LANModelTests {
    private func model(_ store: Store) -> AppModel { AppModel(store: store) }

    @Test("Trust on a device that only Bonjour reported trusts it and persists the record")
    func blessBonjourOnlyDevice() async throws {
        let store = try Store(location: .memory)
        let model = model(store)
        let now = Date()
        // Bonjour answers merge into `lanDevices` without passing through the baseline store.
        let tv = LanDevice(ip: "192.168.1.50", hostname: "Living Room TV", source: .mdns, firstSeen: now, lastSeen: now)
        model.lanDevices = LanDevices.merge(model.lanDevices, [tv], at: now)

        model.blessLANDevice("192.168.1.50")

        #expect(model.lanDevices.first { $0.ip == "192.168.1.50" }?.isTrusted == true)
        #expect(model.lanBaseline.record(for: "192.168.1.50")?.blessed == true)
        await model.flushPersistence()
        let raw = try #require(try await store.setting(StoreKey.lanBaseline))
        let saved = try JSONDecoder().decode(LanBaselineStore.self, from: Data(raw.utf8))
        #expect(saved.record(for: "192.168.1.50")?.blessed == true)
    }

    @Test("A refresh that learns a new device saves the baseline, so first-seen survives a relaunch")
    func refreshPersistsBaseline() async throws {
        let store = try Store(location: .memory)
        let model = model(store)
        let firstSeen = Date(timeIntervalSince1970: 1_800_000_000)
        let printer = LanDevice(ip: "192.168.1.40", mac: "3c:22:fb:1a:2b:3c", hostname: "printer.local",
                                source: .arp, firstSeen: firstSeen, lastSeen: firstSeen)

        model.absorbLANObservations([printer], now: firstSeen)
        await model.flushPersistence()

        let raw = try #require(try await store.setting(StoreKey.lanBaseline))
        let saved = try JSONDecoder().decode(LanBaselineStore.self, from: Data(raw.utf8))
        #expect(saved.record(for: "192.168.1.40")?.firstSeen == firstSeen)
        #expect(model.lanDevices.map(\.ip) == ["192.168.1.40"])
    }

    @Test("Trust state from the baseline is carried onto refreshed devices")
    func refreshCarriesTrust() throws {
        let model = model(try Store(location: .memory))
        let now = Date()
        let laptop = LanDevice(ip: "192.168.1.7", mac: "a4:c1:38:00:00:01", source: .arp, firstSeen: now, lastSeen: now)
        model.absorbLANObservations([laptop], now: now)
        model.blessLANDevice("192.168.1.7")
        model.absorbLANObservations([laptop], now: now.addingTimeInterval(60))
        #expect(model.lanDevices.first?.isTrusted == true)
    }
}
