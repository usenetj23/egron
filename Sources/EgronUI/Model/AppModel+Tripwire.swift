import Foundation
import EgronCore

/// Tripwires and local-network spoofing: ransomware canary files, a loopback honeyport,
/// and ARP-spoof / Wi-Fi twin detection. Every finding goes into `stickyAlerts`, so it rides
/// the same ignore, clear and once-per-id critical auto-response pipeline as the other
/// detectors (see `refreshSecurityIntelligence`).
extension AppModel {
    /// Canary files per folder: enough that one being opened by accident is not the only
    /// signal, few enough not to clutter the folder.
    static let canariesPerFolder = 2

    // MARK: - Settings

    /// Brings the canaries, the honeyport and the spoof detector in line with the settings.
    /// Called after loading and whenever one of their settings changes.
    func applyTripwireSettings(now: Date = Date()) {
        syncCanaries(now: now)
        syncHoneyPort()
        if !settings.spoofDetectionEnabled { spoofDetector.reset() }
    }

    /// Releases the honeyport socket. Canary files stay on disk on purpose: they are
    /// watched again from the next launch while the setting is on.
    func stopTripwires() {
        honeyPort?.stop()
        honeyPort = nil
        honeyPortListening = nil
    }

    // MARK: - Canary files

    /// The folders canaries go into for the current setting.
    var canaryFolders: [URL] {
        settings.tripwireCanaryLocation.folders.map { canaryHome.appendingPathComponent($0, isDirectory: true) }
    }

    /// Creates the canaries the setting asks for, moves them when the location changed, and
    /// removes Egron's own canary files when the setting is off.
    func syncCanaries(now: Date = Date()) {
        guard settings.tripwireCanariesEnabled else {
            if let monitor = canaryMonitor {
                monitor.removeCanaries()
                canaryMonitor = nil
                persist(.setting(StoreKey.tripwireCanaries, ""))
            }
            canaryPaths = []
            return
        }
        let folders = canaryFolders
        guard let first = folders.first else { return }
        let monitor = canaryMonitor ?? TripwireMonitor(directory: first)
        let wanted = Set(folders.map { $0.standardizedFileURL.path })
        if !Set(monitor.managedFiles.map(\.directoryPath)).isSubset(of: wanted) {
            monitor.removeCanaries()   // the location changed: take the old decoys away
        }
        do {
            for folder in folders {
                try monitor.ensureCanaries(in: folder, count: Self.canariesPerFolder, now: now)
            }
        } catch {
            fail("Couldn’t create the canary files", error.localizedDescription)
        }
        canaryMonitor = monitor
        persistCanaries()
    }

    /// Replaces every canary with a fresh one, after the user checked a tampering finding.
    public func resetCanaries() {
        canaryMonitor?.removeCanaries()
        syncCanaries()
    }

    func persistCanaries() {
        guard let monitor = canaryMonitor else { return }
        canaryPaths = monitor.managedFiles.filter { $0.trippedAt == nil }.map(\.path)
        guard let json = try? monitor.encodeToJSON() else { return }
        persist(.setting(StoreKey.tripwireCanaries, String(decoding: json, as: UTF8.self)))
    }

    /// One scan: each canary found modified or deleted becomes one critical finding and is
    /// then marked tripped, so it is never reported twice (across relaunches too). Egron's own
    /// writes cannot trip it: canaries are only written by `syncCanaries`, which records
    /// the new hash before any scan can read the file.
    func scanCanaries(now: Date) {
        guard settings.tripwireCanariesEnabled, let monitor = canaryMonitor else { return }
        let findings = monitor.scan(now: now)
        guard !findings.isEmpty else { return }
        for finding in findings {
            monitor.markTripped(path: finding.path, at: now)
            let url = URL(fileURLWithPath: finding.path)
            let what = finding.kind == .modified ? "was modified" : "was deleted or renamed"
            raiseSticky(SecurityAlert(kind: .canaryTampered, severity: .critical,
                                      message: "Canary file \"\(url.lastPathComponent)\" in \(url.deletingLastPathComponent().lastPathComponent) \(what).",
                                      entity: finding.path, appNames: [], occurredAt: now))
        }
        persistCanaries()
    }

    // MARK: - Honeyport

    func syncHoneyPort() {
        guard settings.honeyPortEnabled else {
            stopTripwires()
            return
        }
        guard honeyPort == nil else { return }
        let monitor = HoneyPortMonitor()
        do {
            // The preferred decoy port may be taken; any free port still catches sweeps.
            let port: UInt16
            if let preferred = try? monitor.start(port: honeyPortPreferredPort) {
                port = preferred
            } else {
                port = try monitor.start(port: 0)
            }
            honeyPort = monitor
            honeyPortListening = port
        } catch {
            fail("Couldn’t open the honeyport", error.localizedDescription)
        }
    }

    /// Drains the honeyport: each hit (at most one per port per minute) is a warning naming
    /// the port and the sender.
    func pollHoneyPort(now: Date) {
        guard let monitor = honeyPort else { return }
        for hit in monitor.poll(now: now) {
            let source = hit.source.isEmpty ? "an unknown sender" : hit.source
            raiseSticky(SecurityAlert(kind: .honeyPortProbe, severity: .warning,
                                      message: "\(source) sent a packet to Egron’s decoy UDP port \(hit.port).",
                                      entity: hit.source.isEmpty ? "port \(hit.port)" : hit.source,
                                      appNames: [], occurredAt: hit.detectedAt), keepFirstDate: false)
        }
    }

    // MARK: - ARP spoofing and Wi-Fi twins

    /// Feeds one LAN refresh to the spoof detector. A changed MAC for the default gateway is
    /// critical; for a device the user trusts it is a warning; other neighbours change MACs
    /// honestly (DHCP reuse, private Wi-Fi addresses) and stay silent. An address answered by
    /// two MACs in the same table read (two interfaces) is ambiguous and skipped.
    func observeNeighbours(_ discovered: [LanDevice], now: Date) {
        guard settings.spoofDetectionEnabled else { return }
        let gateways = Set(discovered.filter { $0.source == .gateway }.map(\.ip)
                           + discovered.filter { $0.source == .ndp && $0.flags.contains("r") }.map(\.ip))
        var macsByIP: [String: Set<String>] = [:]
        for device in discovered where device.source == .arp || device.source == .ndp {
            guard let mac = device.mac, !device.isPermanent, !device.isMulticast else { continue }
            macsByIP[device.ip, default: []].insert(mac)
        }
        for (ip, macs) in macsByIP.sorted(by: { $0.key < $1.key }) {
            guard macs.count == 1, let mac = macs.first,
                  let event = spoofDetector.observe(ip: ip, mac: mac, now: now) else { continue }
            let isGateway = gateways.contains(ip)
            guard isGateway || lanBaseline.record(for: ip)?.blessed == true else { continue }
            let who = isGateway ? "\(ip) (your router)" : ip
            raiseSticky(SecurityAlert(kind: .arpSpoof, severity: isGateway ? .critical : .warning,
                                      message: "\(who) now answers from \(event.newMac) instead of \(event.oldMac).",
                                      entity: ip, appNames: [], occurredAt: now), keepFirstDate: false)
        }
    }

    /// Checks the current Wi-Fi access point against the one first seen for this network name.
    /// The first access point seen for a name becomes its baseline for this run.
    func checkWiFiTwin(now: Date) {
        guard settings.spoofDetectionEnabled, let ssid = network.ssid, !ssid.isEmpty,
              let bssid = currentWiFiBSSID(), !bssid.isEmpty else { return }
        if let event = spoofDetector.checkWifi(ssid: ssid, bssid: bssid, now: now) {
            raiseSticky(SecurityAlert(kind: .wifiTwin, severity: .warning,
                                      message: "\"\(event.ssid)\" is now served by access point \(event.observedBSSID), not \(event.baselineBSSID).",
                                      entity: event.ssid, appNames: [], occurredAt: now))
        } else {
            spoofDetector.feedWifiContext(ssid: ssid, bssid: bssid, now: now)
        }
    }

    /// The network changed: MAC observations from the previous network say nothing about
    /// this one (many home routers share 192.168.1.1), so they start over.
    func networkChangedForSpoofDetection() {
        spoofDetector.resetMACObservations()
    }

    // MARK: - Housekeeping

    /// One tripwire pass: canary scan, honeyport drain and Wi-Fi twin check.
    func pollTripwires(now: Date) {
        scanCanaries(now: now)
        pollHoneyPort(now: now)
        checkWiFiTwin(now: now)
    }

    /// Stores a finding in the 24-hour sticky feed. With `keepFirstDate`, a finding that is
    /// reported again keeps the date it was first raised, so clearing the feed keeps it
    /// cleared and the auto-response does not treat it as new.
    private func raiseSticky(_ alert: SecurityAlert, keepFirstDate: Bool = true) {
        var alert = alert
        if keepFirstDate, let existing = stickyAlerts[alert.id] { alert.occurredAt = existing.occurredAt }
        stickyAlerts[alert.id] = alert
    }
}
