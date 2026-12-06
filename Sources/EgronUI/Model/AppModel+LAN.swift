import Foundation
import EgronCore

/// The LAN map: Egron reads the system's own neighbour tables (`arp -a`, `ndp -a -n`), which macOS
/// maintains from real traffic — no scanning, no broadcasts of our own. Vendors come from the
/// curated OUI table; locally-administered MACs are reported as private, never guessed.
/// The tables can legitimately be empty (macOS prunes neighbours aggressively), so the map is also
/// seeded from the default route and from LAN connections Egron itself observed.
extension AppModel {
    func refreshLANDevices(now: Date = Date()) {
        guard !lanRefreshInFlight else { return }
        lanRefreshInFlight = true
        // Connections live on the main actor; snapshot the LAN peers before detaching.
        let seenLAN = connections.compactMap { connection -> (ip: String, host: String?, interface: String?)? in
            guard connection.endpoint.onLocalSubnet == true,
                  let address = IPAddress(connection.endpoint.ip),
                  !address.isMulticast, !address.isBroadcast, !address.isLocal else { return nil }
            return (connection.endpoint.ip, connection.endpoint.host, connection.interface.name)
        }
        Task.detached(priority: .utility) {
            // `-n`: no reverse lookup per entry, which can take minutes on a large LAN.
            let arp = Self.captureText("/usr/sbin/arp", ["-a", "-n"])
            let ndp = Self.captureText("/usr/sbin/ndp", ["-a", "-n"])
            let route = Self.captureText("/sbin/route", ["-n", "get", "default"])
            var discovered: [LanDevice] = []
            if let arp { discovered.append(contentsOf: LanDevices.parseArpTable(arp, at: now).devices) }
            if let ndp { discovered.append(contentsOf: LanDevices.parseNDPTable(ndp, at: now).devices) }
            if let route, let gateway = Self.parseDefaultGateway(route) {
                // The router is always there even when the ARP table came back empty,
                // and it is the one neighbour worth showing.
                discovered.append(gateway)
            }
            for peer in seenLAN {
                discovered.append(LanDevice(ip: peer.ip, interface: peer.interface,
                                            hostname: peer.host, source: .flow, firstSeen: now))
            }
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.lanRefreshInFlight = false
                self.absorbLANObservations(discovered, now: now)
            }
        }
    }

    /// Folds one refresh's observations in. Trust state lives in the baseline store
    /// (drifter-mac port, see Net/LanBaseline.swift): folding live devices in keeps
    /// bless/unbless across refreshes, the trust state is carried back onto the shown
    /// devices, and the store is saved whenever it learned something, so first-seen
    /// dates survive a relaunch. New untrusted devices are announced once each.
    func absorbLANObservations(_ discovered: [LanDevice], now: Date) {
        observeNeighbours(discovered, now: now)
        if lanBaseline.merge(live: discovered, now: now) { persistLANBaseline() }
        lanDevices = LanDevices.merge(lanDevices, discovered.map { applyBaselineTrust($0) }, at: now)
        notifyNewLANDevices(now: now)
    }

    /// `route -n get default` → the `gateway:` and `interface:` lines as one device.
    nonisolated static func parseDefaultGateway(_ text: String) -> LanDevice? {
        var gateway: String?, interface: String?
        for line in text.components(separatedBy: "\n") {
            let parts = line.trimmingCharacters(in: .whitespaces)
                .split(separator: ":", maxSplits: 1, omittingEmptySubsequences: true)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            if key == "gateway", !value.isEmpty { gateway = value }
            if key == "interface", !value.isEmpty { interface = value }
        }
        guard let gateway else { return nil }
        return LanDevice(ip: gateway, interface: interface, hostname: "Default gateway",
                         source: .gateway, firstSeen: Date())
    }

    /// Runs a system tool and returns its stdout, or nil when it cannot run. Off the main actor,
    /// so `waitUntilExit` never blocks the UI.
    private nonisolated static func captureText(_ path: String, _ arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let out = Pipe()
        process.standardOutput = out
        process.standardError = Pipe()
        do { try process.run() } catch { return nil }
        // Drain the pipe before waiting: output larger than the pipe buffer would otherwise
        // block the child on write while this thread waits for it to exit.
        let data = out.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        return String(data: data, encoding: .utf8)
    }

    // MARK: - Trust baseline (drifter-mac port)

    /// Carries the baseline's trust state onto a freshly discovered device: blessed
    /// becomes `isTrusted`, the user's label becomes `userLabel`. Unknown addresses
    /// (never seen before) pass through untouched.
    func applyBaselineTrust(_ device: LanDevice) -> LanDevice {
        guard let record = lanBaseline.record(for: device.ip) else { return device }
        var device = device
        device.isTrusted = record.blessed
        if let label = record.label, !label.isEmpty { device.userLabel = label }
        return device
    }

    /// Marks a LAN device as trusted so it stops being offered as a new-comer. The
    /// blessing persists. A shown device the store has not recorded yet (Bonjour answers
    /// are not folded into the baseline) is recorded first, so the blessing sticks.
    public func blessLANDevice(_ address: String) {
        if lanBaseline.record(for: address) == nil,
           let device = lanDevices.first(where: { $0.ip == LanDevices.normalize(ip: address) }) {
            lanBaseline.merge(live: [device], now: device.lastSeen)
        }
        lanBaseline.bless(address: address)
        applyBaselineTrustToDevices()
        persistLANBaseline()
    }

    /// Undoes `blessLANDevice`; the device becomes new-comer material again.
    public func unblessLANDevice(_ address: String) {
        lanBaseline.unbless(address: address)
        applyBaselineTrustToDevices()
        persistLANBaseline()
    }

    private func applyBaselineTrustToDevices() {
        lanDevices = lanDevices.map { applyBaselineTrust($0) }
    }

    /// Announces new untrusted devices once each, settings-gated inside `notifyNewDevice`.
    private func notifyNewLANDevices(now: Date) {
        for device in lanBaseline.newUntrusted(now: now) where !notifiedNewLANDevices.contains(device.address) {
            notifiedNewLANDevices.insert(device.address)
            notifyNewDevice(device.label ?? device.hostname ?? device.address, address: device.address)
        }
    }

    private func persistLANBaseline() {
        guard let data = try? JSONEncoder().encode(lanBaseline) else { return }
        persist(.setting(StoreKey.lanBaseline, String(decoding: data, as: UTF8.self)))
    }
}
