import Foundation
import Testing
import EgronCore
@testable import EgronUI

/// Canary files, the honeyport and spoof detection as the model wires them: settings switch
/// them on and off, and their findings reach `securityAlerts` through the sticky feed.
@MainActor
@Suite("Tripwire model", .serialized) struct TripwireModelTests {
    private func makeModel(store: Store? = nil) throws -> (AppModel, URL) {
        let home = FileManager.default.temporaryDirectory
            .appendingPathComponent("egron-tripwire-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        let model = AppModel(store: try store ?? Store(location: .memory))
        model.canaryHome = home
        model.honeyPortPreferredPort = 0
        return (model, home)
    }

    private func alerts(_ model: AppModel, _ kind: SecurityAlertKind) -> [SecurityAlert] {
        model.securityAlerts.filter { $0.kind == kind }
    }

    // MARK: Canaries

    @Test("Enabling places canaries in Documents and Desktop, and Egron's own writes raise nothing")
    func enablingPlacesCanaries() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true }

        let paths = model.canaryPaths
        #expect(paths.count == 2 * AppModel.canariesPerFolder)
        #expect(paths.allSatisfy { FileManager.default.fileExists(atPath: $0) })
        #expect(paths.filter { $0.contains("/Documents/") }.count == AppModel.canariesPerFolder)
        #expect(paths.filter { $0.contains("/Desktop/") }.count == AppModel.canariesPerFolder)

        // Reset and a location change rewrite the files; neither may count as tampering.
        model.resetCanaries()
        model.updateSettings(by: .user) { $0.tripwireCanaryLocation = .documents }
        let now = Date()
        model.pollTripwires(now: now)
        model.refreshSecurityIntelligence(now: now)
        #expect(alerts(model, .canaryTampered).isEmpty)
        #expect(model.canaryPaths.count == AppModel.canariesPerFolder)
        #expect(!FileManager.default.fileExists(atPath: paths.first { $0.contains("/Desktop/") }!))
    }

    @Test("A modified canary raises one critical finding, once")
    func modifiedCanaryRaisesOnce() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true }
        let target = try #require(model.canaryPaths.first)
        try Data("encrypted".utf8).write(to: URL(fileURLWithPath: target))

        let t0 = Date()
        model.pollTripwires(now: t0)
        model.refreshSecurityIntelligence(now: t0)
        let found = alerts(model, .canaryTampered)
        #expect(found.count == 1)
        #expect(found.first?.severity == .critical)
        #expect(found.first?.entity == target)
        #expect(model.handledCriticals[found.first?.id ?? ""] != nil)

        // Later passes keep the one finding and do not report the canary again.
        let t1 = t0.addingTimeInterval(60)
        model.pollTripwires(now: t1)
        model.refreshSecurityIntelligence(now: t1)
        #expect(alerts(model, .canaryTampered).count == 1)
        #expect(alerts(model, .canaryTampered).first?.occurredAt == t0)
    }

    @Test("A deleted canary is a finding too")
    func deletedCanaryRaises() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true }
        try FileManager.default.removeItem(atPath: try #require(model.canaryPaths.last))
        let now = Date()
        model.pollTripwires(now: now)
        model.refreshSecurityIntelligence(now: now)
        #expect(alerts(model, .canaryTampered).count == 1)
    }

    @Test("Disabling removes Egron's canary files and nothing else")
    func disablingRemovesFiles() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true }
        let paths = model.canaryPaths
        let userFile = home.appendingPathComponent("Documents/notes.txt")
        try Data("mine".utf8).write(to: userFile)

        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = false }

        #expect(paths.allSatisfy { !FileManager.default.fileExists(atPath: $0) })
        #expect(FileManager.default.fileExists(atPath: userFile.path))
        #expect(model.canaryPaths.isEmpty)
        #expect(model.canaryMonitor == nil)
    }

    @Test("Canaries survive a relaunch and are still watched")
    func canariesPersist() async throws {
        let store = try Store(location: .memory)
        let (model, home) = try makeModel(store: store)
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.tripwireCanariesEnabled = true }
        let paths = model.canaryPaths
        await model.flushPersistence()

        let again = AppModel(store: store)
        again.canaryHome = home
        await again.load()
        again.applyTripwireSettings()
        #expect(Set(again.canaryPaths) == Set(paths))
        try Data("changed".utf8).write(to: URL(fileURLWithPath: paths[0]))
        let now = Date()
        again.pollTripwires(now: now)
        again.refreshSecurityIntelligence(now: now)
        #expect(again.securityAlerts.filter { $0.kind == .canaryTampered }.count == 1)
    }

    // MARK: Honeyport

    @Test("A packet on the honeyport becomes a warning naming the port and the sender")
    func honeyPortHit() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.honeyPortEnabled = true }
        let port = try #require(model.honeyPortListening)

        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let payload: [UInt8] = [0x02]
        let sent = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(sent == 1)
        usleep(50_000)

        let now = Date()
        model.pollTripwires(now: now)
        model.refreshSecurityIntelligence(now: now)
        let found = alerts(model, .honeyPortProbe)
        #expect(found.count == 1)
        #expect(found.first?.severity == .warning)
        #expect(found.first?.message.contains("\(port)") == true)
        #expect(found.first?.message.contains("127.0.0.1") == true)

        model.updateSettings(by: .user) { $0.honeyPortEnabled = false }
        #expect(model.honeyPortListening == nil)
        #expect(model.honeyPort == nil)
    }

    // MARK: Spoof detection

    private func arp(_ ip: String, _ mac: String, at date: Date) -> LanDevice {
        LanDevice(ip: ip, interface: "en0", mac: mac, source: .arp, firstSeen: date, lastSeen: date)
    }

    @Test("The router answering from a new MAC is a critical finding; an unknown neighbour is not")
    func arpSpoofOnGateway() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        let t0 = Date()
        let gateway = LanDevice(ip: "192.168.1.1", interface: "en0", hostname: "Default gateway",
                                source: .gateway, firstSeen: t0)
        model.absorbLANObservations([gateway, arp("192.168.1.1", "a4:c1:38:00:00:01", at: t0),
                                     arp("192.168.1.20", "a4:c1:38:00:00:20", at: t0)], now: t0)
        let t1 = t0.addingTimeInterval(60)
        model.absorbLANObservations([gateway, arp("192.168.1.1", "de:ad:be:ef:00:01", at: t1),
                                     arp("192.168.1.20", "de:ad:be:ef:00:20", at: t1)], now: t1)
        model.refreshSecurityIntelligence(now: t1)

        let found = alerts(model, .arpSpoof)
        #expect(found.map(\.entity) == ["192.168.1.1"])
        #expect(found.first?.severity == .critical)
        #expect(found.first?.message.contains("DE:AD:BE:EF:00:01") == true)
    }

    @Test("A trusted device changing MAC is a warning; a network change starts over")
    func arpSpoofOnTrustedDevice() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        let t0 = Date()
        model.absorbLANObservations([arp("192.168.1.7", "a4:c1:38:00:00:07", at: t0)], now: t0)
        model.blessLANDevice("192.168.1.7")
        // Moving to another network: the same address there is a different device.
        model.networkChanged(NetworkContext(ssid: "Office"))
        let t1 = t0.addingTimeInterval(60)
        model.absorbLANObservations([arp("192.168.1.7", "a4:c1:38:00:00:99", at: t1)], now: t1)
        model.refreshSecurityIntelligence(now: t1)
        #expect(alerts(model, .arpSpoof).isEmpty)

        let t2 = t1.addingTimeInterval(60)
        model.absorbLANObservations([arp("192.168.1.7", "de:ad:be:ef:00:07", at: t2)], now: t2)
        model.refreshSecurityIntelligence(now: t2)
        #expect(alerts(model, .arpSpoof).first?.severity == .warning)
    }

    @Test("The same Wi-Fi name on a different access point is a Wi-Fi twin warning")
    func wifiTwin() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        final class AccessPoint { var bssid = "aa:bb:cc:00:00:01" }
        let accessPoint = AccessPoint()
        model.currentWiFiBSSID = { accessPoint.bssid }
        model.networkChanged(NetworkContext(ssid: "HomeNet"))
        let t0 = Date()
        model.pollTripwires(now: t0)
        model.refreshSecurityIntelligence(now: t0)
        #expect(alerts(model, .wifiTwin).isEmpty)

        accessPoint.bssid = "aa:bb:cc:00:00:02"
        let t1 = t0.addingTimeInterval(60)
        model.pollTripwires(now: t1)
        model.refreshSecurityIntelligence(now: t1)
        let found = alerts(model, .wifiTwin)
        #expect(found.count == 1)
        #expect(found.first?.severity == .warning)
        #expect(found.first?.entity == "HomeNet")
    }

    @Test("With spoof detection off, nothing is reported")
    func spoofDetectionOff() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.spoofDetectionEnabled = false }
        let t0 = Date()
        let gateway = LanDevice(ip: "192.168.1.1", source: .gateway, firstSeen: t0)
        model.absorbLANObservations([gateway, arp("192.168.1.1", "a4:c1:38:00:00:01", at: t0)], now: t0)
        model.absorbLANObservations([gateway, arp("192.168.1.1", "de:ad:be:ef:00:01", at: t0)], now: t0)
        model.refreshSecurityIntelligence(now: t0)
        #expect(alerts(model, .arpSpoof).isEmpty)
    }

    @Test("Ignoring the finding kind keeps it out of the feed")
    func ignoredKindIsFiltered() throws {
        let (model, home) = try makeModel()
        defer { try? FileManager.default.removeItem(at: home) }
        model.updateSettings(by: .user) { $0.alertsIgnoredKinds = [SecurityAlertKind.arpSpoof.rawValue] }
        let t0 = Date()
        let gateway = LanDevice(ip: "192.168.1.1", source: .gateway, firstSeen: t0)
        model.absorbLANObservations([gateway, arp("192.168.1.1", "a4:c1:38:00:00:01", at: t0)], now: t0)
        model.absorbLANObservations([gateway, arp("192.168.1.1", "de:ad:be:ef:00:01", at: t0)], now: t0)
        model.refreshSecurityIntelligence(now: t0)
        #expect(alerts(model, .arpSpoof).isEmpty)
    }
}

@Suite("Tripwire settings")
struct TripwireSettingsTests {
    @Test("Defaults: canaries and honeyport off, spoof detection on")
    func defaults() {
        let settings = AppSettings()
        #expect(!settings.tripwireCanariesEnabled)
        #expect(!settings.honeyPortEnabled)
        #expect(settings.spoofDetectionEnabled)
        #expect(settings.tripwireCanaryLocation == .documentsAndDesktop)
    }

    @Test("Older settings decode with the defaults; an unknown location falls back")
    func tolerantDecoding() throws {
        let old = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"showAlerts":false}"#.utf8))
        #expect(!old.tripwireCanariesEnabled && old.spoofDetectionEnabled)
        let future = try JSONDecoder().decode(AppSettings.self,
                                              from: Data(#"{"tripwireCanariesEnabled":true,"tripwireCanaryLocation":"downloads"}"#.utf8))
        #expect(future.tripwireCanariesEnabled)
        #expect(future.tripwireCanaryLocation == .documentsAndDesktop)
    }
}
