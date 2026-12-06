import Foundation
import Testing
@testable import EgronCore

// Hermetic by construction: the sweeper tests drive `ArpSweeper` through
// `FakeSweepRunner` (no processes, no network), and the store / detector
// tests run on fixed dates. `swift test --filter LanBaseline` finds every
// suite here because each type name carries the prefix.

// MARK: - Fake command runner

/// Records every command and answers from canned output. `arpOutput` is fixed
/// at init, so reads need no lock; only the call log is mutable.
final class FakeSweepRunner: SweepCommandRunner, @unchecked Sendable {
    let arpOutput: String
    let arpExitCode: Int32
    private let lock = NSLock()
    private var loggedCalls: [(executable: String, args: [String])] = []

    init(arpOutput: String = "", arpExitCode: Int32 = 0) {
        self.arpOutput = arpOutput
        self.arpExitCode = arpExitCode
    }

    var calls: [(executable: String, args: [String])] { lock.withLock { loggedCalls } }
    var pingCalls: [(executable: String, args: [String])] { calls.filter { $0.executable == ArpSweeper.pingExecutable } }
    var arpCalls: [(executable: String, args: [String])] { calls.filter { $0.executable == ArpSweeper.arpExecutable } }

    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        lock.withLock { loggedCalls.append((executable, args)) }
        if executable == ArpSweeper.arpExecutable { return (arpOutput, arpExitCode) }
        return ("", 0)
    }
}

// MARK: - Baseline store

@Suite("LanBaseline store")
struct LanBaselineStoreTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("merge adds records, refreshes known fields, never un-blesses or drops")
    func mergeIsAdditiveAndConservative() {
        var store = LanBaselineStore()
        let first = LanDevice(ip: "192.168.1.50", mac: "AA:BB:CC:DD:EE:FF", firstSeen: t0, lastSeen: t0)
        store.merge(live: [first], now: t0)
        #expect(store.records.count == 1)
        #expect(store.records[0].blessed == false)
        #expect(store.records[0].firstSeen == t0)

        store.bless(address: "192.168.1.50")
        store.records[0].label = "the router"

        // An hour later the same IP answers with a different MAC and a name.
        let later = LanDevice(ip: "192.168.1.50", mac: "11:22:33:44:55:66", hostname: "phone",
                              firstSeen: t0, lastSeen: t0)
        let t1 = t0.addingTimeInterval(3600)
        store.merge(live: [later], now: t1)

        let record = try! #require(store.record(for: "192.168.1.50"))
        #expect(record.blessed == true, "merge must never un-bless")
        #expect(record.label == "the router", "merge must never clear the user label")
        #expect(record.firstSeen == t0, "firstSeen must not move")
        #expect(record.lastSeen == t1, "lastSeen advances to the merge time")
        #expect(record.mac == "11:22:33:44:55:66", "known fields refresh from the live observation")
        #expect(record.hostname == "phone")

        // A scan where the device is simply absent keeps the record.
        store.merge(live: [], now: t1.addingTimeInterval(60))
        #expect(store.records.count == 1)
        #expect(store.record(for: "192.168.1.50")?.lastSeen == t1)
    }

    @Test("bless and unbless match addresses case- and zone-insensitively")
    func blessMatching() throws {
        var store = LanBaselineStore()
        store.merge(live: [LanDevice(ip: "FE80::1", firstSeen: t0)], now: t0)
        #expect(store.records.count == 1)

        store.bless(address: "fe80::1%lo0")
        #expect(store.record(for: "fe80::1")?.blessed == true)
        store.unbless(address: "FE80::1")
        #expect(store.record(for: "fe80::1")?.blessed == false)

        // Blessing an unknown address creates nothing.
        store.bless(address: "10.9.9.9")
        #expect(store.records.count == 1)
    }

    @Test("newUntrusted honours the window and never returns blessed records")
    func newUntrustedWindow() {
        var store = LanBaselineStore()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let old = LanDeviceRecord(address: "192.168.1.10", firstSeen: now.addingTimeInterval(-25 * 3600))
        let recent = LanDeviceRecord(address: "192.168.1.11", firstSeen: now.addingTimeInterval(-3600))
        let blessed = LanDeviceRecord(address: "192.168.1.12", blessed: true, firstSeen: now.addingTimeInterval(-60))
        store = LanBaselineStore(records: [old, recent, blessed])

        #expect(store.newUntrusted(now: now).map(\.address) == ["192.168.1.11"], "default window is 24 h")
        #expect(store.newUntrusted(now: now, window: nil).map(\.address) == ["192.168.1.10", "192.168.1.11"],
                "nil window means every un-blessed record")
        #expect(store.newUntrusted(now: now, window: 2 * 3600).map(\.address) == ["192.168.1.11"])
    }

    @Test("snapshot maps records back to LanDevice for the UI")
    func snapshotMapping() {
        let store = LanBaselineStore(records: [
            LanDeviceRecord(address: "192.168.1.1", mac: "AA:BB:CC:DD:EE:FF", hostname: "printer",
                            label: "HP laser", blessed: true, firstSeen: t0, source: "ndp"),
            LanDeviceRecord(address: "192.168.1.2", firstSeen: t0, source: "not-a-source"),
        ])
        let devices = store.snapshot()
        #expect(devices.count == 2)
        #expect(devices[0].ip == "192.168.1.1")
        #expect(devices[0].isTrusted == true)
        #expect(devices[0].userLabel == "HP laser")
        #expect(devices[0].source == .ndp)
        #expect(devices[1].source == .arp, "unknown source strings fall back to .arp")
        #expect(devices[1].isTrusted == false)
    }

    @Test("the store survives a Codable JSON round trip")
    func codableRoundTrip() throws {
        var store = LanBaselineStore()
        store.merge(live: [LanDevice(ip: "192.168.1.50", mac: "AA:BB:CC:DD:EE:FF", hostname: "tv",
                                     source: .mdns, firstSeen: t0, lastSeen: t0)], now: t0)
        store.bless(address: "192.168.1.50")
        store.records[0].label = "living room"

        let data = try JSONEncoder().encode(store)
        let decoded = try JSONDecoder().decode(LanBaselineStore.self, from: data)
        #expect(decoded.records == store.records)
        #expect(decoded.record(for: "192.168.1.50")?.blessed == true)
    }
}

// MARK: - ARP sweeper

@Suite("LanBaseline ARP sweeper")
struct LanBaselineArpSweeperTests {
    private let arpTable = """
    ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
    ? (192.168.1.2) at (incomplete) on en0 ifscope [ethernet]
    router.local (192.168.1.254) at 0:1c:42:ab:cd:ef on en0 ifscope [ethernet]
    """

    @Test("subnetHosts validates /24-ish IPv4 CIDRs and rejects everything else honestly")
    func subnetValidation() {
        let hosts = ArpSweeper.subnetHosts("192.168.1.0/24")
        #expect(hosts?.count == 254)
        #expect(hosts?.first == "192.168.1.1")
        #expect(hosts?.last == "192.168.1.254")
        #expect(hosts?.contains("192.168.1.0") == false, "network address skipped")
        #expect(hosts?.contains("192.168.1.255") == false, "broadcast address skipped")

        // Host bits are masked, like CIDR everywhere else in EgronCore.
        #expect(ArpSweeper.subnetHosts("192.168.1.77/24")?.count == 254)
        // /31 keeps both addresses (RFC 3021 point-to-point, no broadcast).
        #expect(ArpSweeper.subnetHosts("192.168.1.0/31") == ["192.168.1.0", "192.168.1.1"])
        // A bare address is a /32.
        #expect(ArpSweeper.subnetHosts("192.168.1.5") == ["192.168.1.5"])

        // Rejections: too many hosts, IPv6, garbage.
        #expect(ArpSweeper.subnetHosts("10.0.0.0/8") == nil)
        #expect(ArpSweeper.subnetHosts("172.16.0.0/16") == nil)
        #expect(ArpSweeper.subnetHosts("fe80::/64") == nil)
        #expect(ArpSweeper.subnetHosts("not a subnet") == nil)
        #expect(ArpSweeper.subnetHosts("") == nil)
    }

    @Test("warm pings every host with -c 1 -W 500, then reads arp -a back")
    func warmPingsThenReadsTable() async {
        let runner = FakeSweepRunner(arpOutput: arpTable)
        let found = await ArpSweeper.warm(subnet: "192.168.1.0/24", runner: runner)

        #expect(found == 2, "two complete entries; the incomplete one is skipped by the parser")
        #expect(runner.pingCalls.count == 254)
        #expect(runner.arpCalls.count == 1)
        #expect(runner.arpCalls.first?.args == ["-a"])
        for call in runner.pingCalls {
            #expect(call.args.count == 5)
            #expect(Array(call.args[0...3]) == ["-c", "1", "-W", "500"],
                    "macOS ping -W is milliseconds: -c 1 -W 500 <ip>")
            #expect(IPAddress(call.args[4]) != nil, "every ping targets a real IPv4 address")
        }
        let pinged = Set(runner.pingCalls.compactMap { IPAddress($0.args[4])?.description })
        #expect(pinged.count == 254)
        #expect(!pinged.contains("192.168.1.0"))
        #expect(!pinged.contains("192.168.1.255"))
    }

    @Test("sweep returns parsed LanDevices; concurrency never changes coverage")
    func sweepParsesAndStaysBounded() async {
        let runner = FakeSweepRunner(arpOutput: arpTable)
        let devices = await ArpSweeper.sweep(subnet: "192.168.1.0/24", runner: runner, concurrency: 4)
        #expect(devices.count == 2)
        #expect(devices.map(\.ip) == ["192.168.1.1", "192.168.1.254"])
        #expect(devices.allSatisfy { $0.source == .arp })
        #expect(devices[1].hostname == "router.local")
        #expect(devices[0].mac == "AA:BB:CC:DD:EE:FF")
        #expect(runner.pingCalls.count == 254, "bounded concurrency still sweeps every host")

        // Concurrency of 1 still covers everything, in order.
        let serial = FakeSweepRunner(arpOutput: arpTable)
        _ = await ArpSweeper.warm(subnet: "192.168.1.0/24", runner: serial, concurrency: 1)
        #expect(serial.pingCalls.count == 254)
        #expect(serial.pingCalls.first?.args[4] == "192.168.1.1")
    }

    @Test("an invalid subnet runs no commands at all")
    func invalidSubnetRunsNothing() async {
        for subnet in ["10.0.0.0/8", "fe80::/64", "garbage"] {
            let runner = FakeSweepRunner(arpOutput: arpTable)
            let found = await ArpSweeper.warm(subnet: subnet, runner: runner)
            #expect(found == 0)
            #expect(runner.calls.isEmpty, "\(subnet) must not trigger any process")
        }
    }

    @Test("a failing arp -a yields no devices instead of pretending")
    func failingArpYieldsNothing() async {
        let runner = FakeSweepRunner(arpOutput: "partial junk", arpExitCode: 1)
        let devices = await ArpSweeper.sweep(subnet: "192.168.1.0/24", runner: runner)
        #expect(devices.isEmpty)
        #expect(runner.pingCalls.count == 254, "pings still happened; only the read-back failed")
    }
}

// MARK: - Spoof and evil-twin detection

@Suite("LanBaseline spoof and evil-twin detection")
struct LanBaselineSpoofDetectorTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("a MAC change on a known IP raises one SpoofEvent; first sight and repeats stay silent")
    func spoofDetection() {
        let detector = SpoofDetector()
        // First sight is never a spoof.
        #expect(detector.observe(ip: "192.168.1.50", mac: "AA:BB:CC:DD:EE:FF", now: t0) == nil)
        // Same MAC in a different casing / separator style is the same MAC.
        #expect(detector.observe(ip: "192.168.1.50", mac: "aa-bb-cc-dd-ee-ff", now: t0.addingTimeInterval(60)) == nil)

        let event = detector.observe(ip: "192.168.1.50", mac: "11:22:33:44:55:66", now: t0.addingTimeInterval(120))
        #expect(event == SpoofEvent(ip: "192.168.1.50", oldMac: "AA:BB:CC:DD:EE:FF",
                                    newMac: "11:22:33:44:55:66", at: t0.addingTimeInterval(120)))
        // The new MAC is now the baseline: one change, one event, not a stream.
        #expect(detector.observe(ip: "192.168.1.50", mac: "11:22:33:44:55:66", now: t0.addingTimeInterval(180)) == nil)
        // A different IP changing its own MAC is independent.
        #expect(detector.observe(ip: "192.168.1.51", mac: "CC:CC:CC:CC:CC:CC", now: t0.addingTimeInterval(181)) == nil)
    }

    @Test("tracking is bounded: an evicted IP is first sight again, not a spoof")
    func trackingIsBounded() {
        let detector = SpoofDetector(maxTrackedIPs: 2)
        #expect(detector.observe(ip: "192.168.1.1", mac: "AA:AA:AA:AA:AA:AA", now: t0) == nil)
        #expect(detector.observe(ip: "192.168.1.2", mac: "BB:BB:BB:BB:BB:BB", now: t0) == nil)
        #expect(detector.observe(ip: "192.168.1.3", mac: "CC:CC:CC:CC:CC:CC", now: t0) == nil)
        #expect(detector.trackedIPCount == 2)
        // .1 was evicted; its new MAC is first sight, so silence.
        #expect(detector.observe(ip: "192.168.1.1", mac: "DD:DD:DD:DD:DD:DD", now: t0) == nil)
        // .3 is still tracked, and changing it does raise.
        #expect(detector.observe(ip: "192.168.1.3", mac: "EE:EE:EE:EE:EE:EE", now: t0) != nil)
    }

    @Test("evil twin: a known SSID on a different BSSID raises; the same radio stays silent")
    func evilTwinDetection() {
        let detector = SpoofDetector()
        detector.feedWifiContext(ssid: "HomeNet", bssid: "AA:BB:CC:DD:EE:FF", now: t0)

        // Same radio, different casing / separators: silent.
        #expect(detector.checkWifi(ssid: "HomeNet", bssid: "aa-bb-cc-dd-ee-ff", now: t0.addingTimeInterval(60)) == nil)
        // SSID matching is case-insensitive; the BSSID is not.
        let twin = detector.checkWifi(ssid: "homenet", bssid: "11:22:33:44:55:66", now: t0.addingTimeInterval(120))
        #expect(twin == WifiTwinEvent(ssid: "HomeNet", baselineBSSID: "AA:BB:CC:DD:EE:FF",
                                      observedBSSID: "11:22:33:44:55:66", at: t0.addingTimeInterval(120)))
        // An unknown SSID has no baseline to betray: silent.
        #expect(detector.checkWifi(ssid: "CafeFree", bssid: "99:99:99:99:99:99", now: t0.addingTimeInterval(180)) == nil)
        // Empty context is never baselined.
        detector.feedWifiContext(ssid: "  ", bssid: "AA:BB:CC:DD:EE:FF", now: t0)
        #expect(detector.checkWifi(ssid: "", bssid: "11:22:33:44:55:66", now: t0) == nil)
    }

    @Test("reset clears exactly the state it claims to")
    func resetsAreSurgical() {
        let detector = SpoofDetector()
        detector.feedWifiContext(ssid: "HomeNet", bssid: "AA:BB:CC:DD:EE:FF", now: t0)
        #expect(detector.observe(ip: "192.168.1.50", mac: "AA:BB:CC:DD:EE:FF", now: t0) == nil)

        detector.resetWifiContext()
        #expect(detector.checkWifi(ssid: "HomeNet", bssid: "11:22:33:44:55:66", now: t0) == nil,
                "Wi-Fi baseline gone")
        #expect(detector.observe(ip: "192.168.1.50", mac: "11:22:33:44:55:66", now: t0) != nil,
                "MAC observations survived the Wi-Fi reset")

        detector.resetMACObservations()
        #expect(detector.observe(ip: "192.168.1.50", mac: "CC:CC:CC:CC:CC:CC", now: t0) == nil,
                "MAC observations gone; first sight again")
        detector.feedWifiContext(ssid: "HomeNet", bssid: "AA:BB:CC:DD:EE:FF", now: t0)  // re-baseline
        #expect(detector.checkWifi(ssid: "HomeNet", bssid: "11:22:33:44:55:66", now: t0) != nil,
                "Wi-Fi baseline survived the MAC reset")

        detector.reset()
        #expect(detector.trackedIPCount == 0)
        #expect(detector.checkWifi(ssid: "HomeNet", bssid: "11:22:33:44:55:66", now: t0) == nil)
    }
}