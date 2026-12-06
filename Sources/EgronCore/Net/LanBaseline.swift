import Foundation

// MARK: - LAN baseline, ARP sweep, and spoof / evil-twin detection
//
// The "bless your LAN once, then watch for drift" shape — a persisted record
// per device the user has confirmed, live neighbour tables folded in without
// ever un-blessing, and alerts for what is new or has changed underneath you —
// is informed by two MIT-licensed projects: **msjurset/drifter-mac** and
// **plusmalias/netwatch** (both MIT). The Swift here is original to Egron; no
// code is ported from either repository.
//
// Three pieces, all process-free (EgronCore never spawns anything itself):
//
//   LanBaselineStore  the persisted baseline; Codable JSON, caller does the I/O
//   ArpSweeper        warms the kernel neighbour cache so `arp -a` fills up,
//                     through an injected SweepCommandRunner (tests use a fake)
//   SpoofDetector     ARP-spoof and evil-twin suspicion from raw observations
//
// Design notes worth keeping:
//   - macOS `ping -W` takes MILLISECONDS (Linux takes seconds); the sweeper
//     uses `-W 500` for a half-second wait. Egron is macOS-only, so the
//     millisecond reading is the correct one.
//   - A merge never un-blesses and never drops a record: the baseline is the
//     user's confirmed truth; live tables only add and refresh it.
//   - MAC comparisons are canonicalised (OuiPrefix) so `aa-bb-…` and
//     `AA:BB:…` are the same address, not a "spoof".

// MARK: - The persisted record

/// One device in the user's LAN baseline. `id` is a stable UUID (not the
/// address) so a record can be renamed or re-addressed without losing its
/// identity; `address` is the normalised IP and is what lookups match on.
public struct LanDeviceRecord: Identifiable, Codable, Sendable, Hashable {
    public var id: UUID
    /// Normalised address (`LanDevices.normalize`), lowercased.
    public var address: String
    public var mac: String?
    public var vendor: String?
    public var hostname: String?
    /// The user's name for the device; survives merges untouched.
    public var label: String?
    /// Set by the user: a blessed device is never offered as a new-comer.
    public var blessed: Bool
    public var firstSeen: Date
    public var lastSeen: Date
    /// `LanDeviceSource.rawValue`; unknown strings map back to `.arp` in
    /// `snapshot()` rather than failing the decode.
    public var source: String

    public var deviceSource: LanDeviceSource { LanDeviceSource(rawValue: source) ?? .arp }

    public init(id: UUID = UUID(), address: String, mac: String? = nil, vendor: String? = nil,
                hostname: String? = nil, label: String? = nil, blessed: Bool = false,
                firstSeen: Date = Date(), lastSeen: Date? = nil,
                source: String = LanDeviceSource.arp.rawValue) {
        self.id = id
        self.address = LanDevices.normalize(ip: address)
        self.mac = mac
        self.vendor = vendor
        self.hostname = hostname
        self.label = label
        self.blessed = blessed
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen ?? firstSeen
        self.source = source
    }
}

// MARK: - The baseline store

/// The persisted LAN baseline. A value type: fold live scans in with
/// `merge(live:at:)`, let the user bless devices, then encode to JSON — the
/// store conforms to `Codable` and does no I/O itself.
///
/// Merges are additive and conservative: a live observation refreshes
/// `lastSeen` and fills known fields, but never un-blesses, never clears a
/// user `label`, and never drops a record that simply did not appear in the
/// latest table (a device that is offline stays in the baseline).
public struct LanBaselineStore: Codable, Sendable {
    /// Default `newUntrusted` window: devices first seen in the last 24 hours.
    public static let defaultUntrustedWindow: TimeInterval = 24 * 3600

    public var records: [LanDeviceRecord]

    public init(records: [LanDeviceRecord] = []) {
        self.records = records
    }

    /// Look a record up by address, case-insensitively (and zone-insensitively,
    /// via `LanDevices.normalize`).
    public func record(for address: String) -> LanDeviceRecord? {
        let needle = LanDevices.normalize(ip: address).lowercased()
        return records.first { LanDevices.normalize(ip: $0.address).lowercased() == needle }
    }

    /// Fold live observations into the baseline.
    ///
    /// Existing records: `lastSeen` advances to the newest of the stored value,
    /// the observation's own `lastSeen`, and `now` — `merge(live:at:)` asserts
    /// the observations are current as of `now`, mirroring
    /// `LanDevices.merge(_:at:)`. Known fields (`mac`, `vendor`, `hostname`)
    /// update when the live device carries a value; `blessed`, `label`,
    /// `firstSeen` and `source` are never touched here.
    /// New addresses are appended as un-blessed records.
    ///
    /// Returns true when the baseline learned something worth saving: a new record, or
    /// a changed `mac`/`vendor`/`hostname`. A `lastSeen` refresh alone returns false.
    @discardableResult
    public mutating func merge(live: [LanDevice], now: Date = Date()) -> Bool {
        var changed = false
        for device in live {
            let key = device.id.lowercased()
            if let index = records.firstIndex(where: { $0.address.lowercased() == key }) {
                records[index].lastSeen = max(records[index].lastSeen, device.lastSeen, now)
                if let mac = device.mac, records[index].mac != mac { records[index].mac = mac; changed = true }
                if let vendor = device.vendor, records[index].vendor != vendor { records[index].vendor = vendor; changed = true }
                if let hostname = device.hostname, records[index].hostname != hostname {
                    records[index].hostname = hostname; changed = true
                }
            } else {
                changed = true
                records.append(LanDeviceRecord(address: device.ip, mac: device.mac, vendor: device.vendor,
                                               hostname: device.hostname, firstSeen: device.firstSeen,
                                               lastSeen: max(device.lastSeen, now),
                                               source: device.source.rawValue))
            }
        }
        return changed
    }

    /// Mark the device at `address` as trusted. Case-insensitive; an unknown
    /// address is ignored (blessing never creates records).
    public mutating func bless(address: String) {
        guard let index = records.firstIndex(where: { $0.address.lowercased() == LanDevices.normalize(ip: address).lowercased() }) else { return }
        records[index].blessed = true
    }

    /// Undo `bless(address:)`. The record stays; it becomes new-comer material
    /// again.
    public mutating func unbless(address: String) {
        guard let index = records.firstIndex(where: { $0.address.lowercased() == LanDevices.normalize(ip: address).lowercased() }) else { return }
        records[index].blessed = false
    }

    /// Devices the user has not blessed and has not had long: `firstSeen`
    /// within `window` of `now`. Pass `window: nil` for every un-blessed
    /// record regardless of age. Blessed records are never returned.
    public func newUntrusted(now: Date = Date(), window: TimeInterval? = LanBaselineStore.defaultUntrustedWindow) -> [LanDeviceRecord] {
        records.filter { record in
            guard !record.blessed else { return false }
            if let window { return now.timeIntervalSince(record.firstSeen) <= window }
            return true
        }
    }

    /// Map the baseline back to `LanDevice` for the UI. `blessed` becomes
    /// `isTrusted`, `label` becomes `userLabel`, and the stored source string
    /// maps best-effort (`LanDeviceSource(rawValue:)`, falling back to `.arp`).
    public func snapshot() -> [LanDevice] {
        records.map { record in
            LanDevice(ip: record.address, mac: record.mac, hostname: record.hostname, vendor: record.vendor,
                      source: record.deviceSource, firstSeen: record.firstSeen, lastSeen: record.lastSeen,
                      isTrusted: record.blessed, userLabel: record.label)
        }
    }
}

// MARK: - ARP sweeping

/// How `ArpSweeper` runs external commands. EgronCore stays process-free: the
/// app layer injects a real `Process`-backed runner; tests inject a fake.
/// `Sendable` is required so the sweeper can fan pings out over a task group.
public protocol SweepCommandRunner: Sendable {
    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32)
}

/// Warms the kernel ARP cache so a subsequent `arp -a` shows the whole local
/// segment: pings every host in a /24-ish subnet, then reads the table back
/// through `LanDevices.parseArpTable`.
///
/// Honest limits: only IPv4 CIDRs with 254 or fewer hosts are accepted
/// (prefixes /24…/32; a bare address is a /32). Anything else — IPv6, /8,
/// garbage — yields no hosts and no commands, never a silent best guess.
///
/// Deliberately not wired into the app: it pings up to 254 hosts, which is active
/// traffic every device on the LAN (and any IDS on it) sees, while the app's LAN map and
/// `SpoofDetector` work from the neighbour tables macOS already maintains from real
/// traffic. It stays available for a future opt-in "scan my network" action.
public enum ArpSweeper {
    /// Hard cap on hosts per sweep (a /24 minus network and broadcast).
    public static let maxHosts = 254
    public static let defaultConcurrency = 32
    /// Absolute paths: daemons and cron jobs do not inherit a useful PATH.
    public static let pingExecutable = "/sbin/ping"
    public static let arpExecutable = "/usr/sbin/arp"

    /// The pingable hosts of `subnet`, excluding the network and broadcast
    /// addresses (a /31 keeps both — RFC 3021 point-to-point; a /32 is the
    /// single address). `nil` when the subnet is not a /24-ish IPv4 CIDR:
    /// unparseable text, IPv6, or more than `maxHosts` hosts.
    public static func subnetHosts(_ subnet: String) -> [String]? {
        guard let cidr = CIDR(subnet.trimmingCharacters(in: .whitespaces)), cidr.network.isIPv4 else { return nil }
        // /24-ish only: fewer than 24 network bits means more than 254 hosts.
        guard cidr.prefixLength >= 32 - 8 else { return nil }
        let bytes = cidr.network.bytes
        let networkValue = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16) | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
        let hostCount = 1 << (32 - cidr.prefixLength)
        // For prefixes shorter than /31 the first and last addresses are the
        // network and broadcast addresses; skip them.
        let skipEdges = cidr.prefixLength < 31
        var hosts: [String] = []
        for offset in 0..<hostCount {
            if skipEdges && (offset == 0 || offset == hostCount - 1) { continue }
            let value = networkValue &+ UInt32(offset)
            hosts.append("\(UInt8((value >> 24) & 0xff)).\(UInt8((value >> 16) & 0xff)).\(UInt8((value >> 8) & 0xff)).\(UInt8(value & 0xff))")
            if hosts.count == maxHosts { break }
        }
        return hosts
    }

    /// Ping every host of `subnet` to force the kernel to resolve (or fail to
    /// resolve) its neighbour entry, then read `arp -a` back and parse it.
    /// Returns the number of devices found; an invalid subnet finds zero and
    /// runs no commands at all.
    ///
    /// `ping -c 1 -W 500`: on macOS `-W` is the wait-for-reply timeout in
    /// **milliseconds** (Linux `ping` takes seconds — Egron is macOS-only, so
    /// the millisecond reading is the correct one). Ping exit codes are
    /// deliberately ignored: an unanswered host simply leaves no ARP entry.
    public static func warm(subnet: String, runner: any SweepCommandRunner, concurrency: Int = defaultConcurrency) async -> Int {
        await sweep(subnet: subnet, runner: runner, concurrency: concurrency).count
    }

    /// Same pipeline as `warm(subnet:runner:concurrency:)`, but returns the
    /// parsed devices instead of a count. `now` timestamps the ARP entries.
    public static func sweep(subnet: String, runner: any SweepCommandRunner, concurrency: Int = defaultConcurrency, at now: Date = Date()) async -> [LanDevice] {
        guard let hosts = subnetHosts(subnet), !hosts.isEmpty else { return [] }
        let limit = Swift.max(1, Swift.min(concurrency, hosts.count))
        // Bounded concurrency: chunk the hosts, one task group per chunk, so
        // at most `limit` pings are ever in flight.
        var start = 0
        while start < hosts.count {
            let end = Swift.min(start + limit, hosts.count)
            await withTaskGroup(of: Void.self) { group in
                for host in hosts[start..<end] {
                    group.addTask {
                        _ = runner.run(pingExecutable, ["-c", "1", "-W", "500", host])
                    }
                }
            }
            start = end
        }
        let table = runner.run(arpExecutable, ["-a"])
        guard table.exitCode == 0 else { return [] }
        return LanDevices.parseArpTable(table.stdout, at: now).devices
    }
}

// MARK: - Spoof and evil-twin detection

/// A known IP answered with a different MAC than the last time we saw it.
/// The caller raises the critical alert; the detector only reports.
public struct SpoofEvent: Sendable, Hashable {
    public let ip: String
    public let oldMac: String
    public let newMac: String
    public let at: Date

    public init(ip: String, oldMac: String, newMac: String, at: Date) {
        self.ip = ip
        self.oldMac = oldMac
        self.newMac = newMac
        self.at = at
    }
}

/// The same SSID answered by a different BSSID than the one the user
/// confirmed — evil-twin suspicion. Again: report only.
public struct WifiTwinEvent: Sendable, Hashable {
    public let ssid: String
    public let baselineBSSID: String
    public let observedBSSID: String
    public let at: Date

    public init(ssid: String, baselineBSSID: String, observedBSSID: String, at: Date) {
        self.ssid = ssid
        self.baselineBSSID = baselineBSSID
        self.observedBSSID = observedBSSID
        self.at = at
    }
}

/// Watches raw neighbour and Wi-Fi observations for the two classic local
/// attacks: ARP spoofing (an IP's MAC changes underneath you) and evil twins
/// (a same-name network on a different radio).
///
/// State is bounded: at most `maxTrackedIPs` (default 512) IPs, least
/// recently observed evicted first, so a long-running session on a busy
/// network cannot grow without limit. An evicted IP treated as "first sight"
/// again is the honest trade — the alternative is unbounded memory.
///
/// Thread-safe (NSLock), matching the PresenceGate / FlowDNAStore pattern.
public final class SpoofDetector: @unchecked Sendable {
    public static let defaultMaxTrackedIPs = 512

    private struct WifiBaseline {
        let ssid: String
        let bssid: String
        let since: Date
    }

    private let lock = NSLock()
    private var macByIP: [String: String] = [:]
    /// Least-recently-used order, oldest first.
    private var lruOrder: [String] = []
    private var wifiBaselines: [String: WifiBaseline] = [:]
    private let maxTrackedIPs: Int

    public init(maxTrackedIPs: Int = SpoofDetector.defaultMaxTrackedIPs) {
        self.maxTrackedIPs = Swift.max(1, maxTrackedIPs)
    }

    /// How many IPs are currently tracked (bounded by `maxTrackedIPs`).
    public var trackedIPCount: Int { lock.withLock { macByIP.count } }

    /// Record that `ip` answered with `mac` at `now`.
    ///
    /// Returns a `SpoofEvent` only when the IP is already known and the MAC
    /// changed; first sight and repeats (in any casing or separator style —
    /// MACs are canonicalised before comparison) are silent. The stored MAC
    /// always advances to the newest observation, so one change raises one
    /// event, not a stream of them.
    public func observe(ip: String, mac: String, now: Date = Date()) -> SpoofEvent? {
        let address = LanDevices.normalize(ip: ip)
        let canonical = Self.canonicalMAC(mac)
        return lock.withLock {
            touchLocked(address)
            let previous = macByIP[address]
            macByIP[address] = canonical
            guard let previous, previous != canonical else { return nil }
            return SpoofEvent(ip: address, oldMac: previous, newMac: canonical, at: now)
        }
    }

    /// Store (or refresh) the confirmed baseline for an SSID: "this name is
    /// served by this radio". Empty SSID or BSSID is ignored — there is
    /// nothing honest to baseline.
    public func feedWifiContext(ssid: String, bssid: String, now: Date = Date()) {
        let trimmedSSID = ssid.trimmingCharacters(in: .whitespaces)
        let trimmedBSSID = bssid.trimmingCharacters(in: .whitespaces)
        guard !trimmedSSID.isEmpty, !trimmedBSSID.isEmpty else { return }
        lock.withLock {
            wifiBaselines[trimmedSSID.lowercased()] = WifiBaseline(ssid: trimmedSSID, bssid: Self.canonicalMAC(trimmedBSSID), since: now)
        }
    }

    /// Check a Wi-Fi observation against the stored baseline. Returns a
    /// `WifiTwinEvent` when the SSID is known and the BSSID differs
    /// (case-insensitively for the SSID, canonicalised for the BSSID);
    /// unknown SSIDs and matching BSSIDs are silent.
    public func checkWifi(ssid: String, bssid: String, now: Date = Date()) -> WifiTwinEvent? {
        let key = ssid.trimmingCharacters(in: .whitespaces).lowercased()
        let observed = Self.canonicalMAC(bssid)
        return lock.withLock {
            guard let baseline = wifiBaselines[key], baseline.bssid != observed else { return nil }
            return WifiTwinEvent(ssid: baseline.ssid, baselineBSSID: baseline.bssid, observedBSSID: observed, at: now)
        }
    }

    /// Clear the Wi-Fi baselines only; MAC observations survive.
    public func resetWifiContext() {
        lock.withLock { wifiBaselines = [:] }
    }

    /// Clear the MAC observations only; Wi-Fi baselines survive.
    public func resetMACObservations() {
        lock.withLock { macByIP = [:]; lruOrder = [] }
    }

    /// Clear everything.
    public func reset() {
        resetMACObservations()
        resetWifiContext()
    }

    // MARK: internals

    private func touchLocked(_ address: String) {
        if let index = lruOrder.firstIndex(of: address) { lruOrder.remove(at: index) }
        lruOrder.append(address)
        while lruOrder.count > maxTrackedIPs {
            let evicted = lruOrder.removeFirst()
            macByIP[evicted] = nil
        }
    }

    /// Canonical `AA:BB:CC:DD:EE:FF`; falls back to the trimmed lowercase
    /// text for anything `OuiPrefix` does not recognise, so comparisons stay
    /// stable instead of throwing away the observation.
    static func canonicalMAC(_ mac: String) -> String {
        OuiPrefix.canonicalMAC(mac) ?? mac.trimmingCharacters(in: .whitespaces).lowercased()
    }
}