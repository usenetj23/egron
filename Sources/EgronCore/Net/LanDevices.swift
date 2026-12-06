import Foundation

// MARK: - Provenance
//
// Neighbour-table edge cases follow Wiretap's `backend/scanner/arp_scanner.py`
// (Wiretap is AGPL-3.0-or-later — same license family as Egron; attribution as agreed for the port): skip `incomplete` entries,
// accept 1–2 hex digits per MAC octet because macOS prints unpadded octets
// (`…:c1:3`, and dropping that entry silently is a bug Wiretap already hit once), keep the
// interface an entry is scoped to, and treat "an IP with no readable MAC" as a format-drift
// signal that must be reported, never swallowed.
//
// These are the parsers only. Running `arp -a` / `ndp -a -n`, reverse DNS, mDNS and the
// scheduling loop belong to the app layer — EgronCore stays free of process spawning here.

/// Where a device record came from. Kernel neighbour tables beat name-service hints.
public enum LanDeviceSource: String, Sendable, Codable, CaseIterable, Hashable {
    case manual, arp, ndp, dns, mdns, gateway, flow

    /// Higher wins in `LanDevices.merge`. `arp`/`ndp` are the kernel's own answers;
    /// `dns`/`mdns` can name a host that is not even there. `gateway` comes from the
    /// routing table (definitely there), `flow` from connections we filtered ourselves.
    public var reliability: Int {
        switch self { case .manual: 4; case .arp, .ndp, .gateway: 3; case .dns, .flow: 2; case .mdns: 1 }
    }
    public var title: String {
        switch self {
        case .manual: "Manual"; case .arp: "ARP"; case .ndp: "NDP"; case .dns: "DNS"
        case .mdns: "Bonjour"; case .gateway: "Route"; case .flow: "Traffic"
        }
    }
}

/// One device on the local network, keyed by IP (Wiretap keys the same way: a device that
/// roams between IPs shows up twice, which is the honest reading of a neighbour table).
public struct LanDevice: Sendable, Codable, Hashable, Identifiable {
    /// Normalized address, zone/scope removed (`fe80::1%lo0` becomes `fe80::1`).
    public var ip: String
    /// The interface the entry is scoped to: `on en0` in `arp -a`, `%en0`/Netif in `ndp`.
    /// Two interfaces can hold the same IPv6 address, so this is not cosmetic.
    public var interface: String?
    public var mac: String?
    public var hostname: String?
    /// From `OuiPrefix` when the MAC is known and the prefix is in the curated table.
    public var vendor: String?
    public var source: LanDeviceSource
    public var firstSeen: Date
    public var lastSeen: Date
    /// Set by the user: a trusted device is never shown as a new-comer warning.
    public var isTrusted: Bool
    /// The user's name for it; beats hostname/vendor in `displayName` and survives merges.
    public var userLabel: String?
    /// Table flags, lowercased: `permanent`, `published`, `r` (ndp router flag)…
    public var flags: [String]

    public var id: String { ip }

    public init(ip: String, interface: String? = nil, mac: String? = nil, hostname: String? = nil,
                vendor: String? = nil, source: LanDeviceSource = .arp, firstSeen: Date = Date(),
                lastSeen: Date? = nil, isTrusted: Bool = false, userLabel: String? = nil, flags: [String] = []) {
        self.ip = LanDevices.normalize(ip: ip)
        self.interface = interface
        self.mac = mac.flatMap(OuiPrefix.canonicalMAC)
        self.hostname = hostname
        self.vendor = vendor ?? self.mac.flatMap(OuiPrefix.vendor(forMAC:))
        self.source = source
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen ?? firstSeen
        self.isTrusted = isTrusted
        self.userLabel = userLabel
        self.flags = flags
    }

    public var address: IPAddress? { IPAddress(ip) }
    public var isIPv6: Bool { address?.isIPv6 ?? ip.contains(":") }
    public var isMulticast: Bool { address?.isMulticast ?? false }
    public var isLoopback: Bool { ip == "127.0.0.1" || ip == "::1" }
    public var isLinkLocal: Bool { ip.hasPrefix("169.254.") || ip.lowercased().hasPrefix("fe80") }
    /// Locally-administered MAC: private/randomized Wi-Fi address (iOS, Android, Windows 11+).
    public var hasPrivateMAC: Bool { mac.map(OuiPrefix.isLocallyAdministered) ?? false }
    public var isPermanent: Bool { flags.contains("permanent") }
    /// Wiretap's heuristic, one notch stronger than the raw bit: the U/L bit says
    /// "not from a vendor block", and no vendor match confirms it.
    public var isRandomizedMAC: Bool { hasPrivateMAC && vendor == nil }
    public var displayName: String { userLabel ?? hostname ?? vendor ?? ip }
    /// What a device list shows when the vendor lookup comes back empty.
    public var vendorSummary: String {
        if let vendor { return vendor }
        return isRandomizedMAC ? "Private address" : "Vendor unknown"
    }
}

/// What one table read produced, with its accounting. Wiretap keeps these counters
/// precisely so a macOS output-format change cannot quietly empty the device list.
public struct LanTableParse: Sendable, Hashable {
    public var devices: [LanDevice]
    /// Lines carrying an IP but no readable MAC, plus `incomplete` ones: shown to the user
    /// in a "N entries skipped" line rather than dropped.
    public var skippedLines: [String]
    public var lineCount = 0
    public var parsedCount = 0
    public var incompleteCount = 0
    public var permanentCount = 0
    public var ipWithoutMACCount = 0

    public init() { self.devices = []; self.skippedLines = [] }
}

public enum LanDevices {
    /// Canonical address text, zone dropped: `fe80::1%lo0` → `fe80::1`, IPv6 lowercased.
    public static func normalize(ip: String) -> String {
        let bare = String(ip.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)[0])
            .trimmingCharacters(in: .whitespaces)
        return IPAddress(bare)?.description ?? bare.lowercased()
    }

    /// Wiretap's randomized-address heuristic: locally-administered bit set, no vendor match.
    public static func isRandomizedMAC(_ mac: String) -> Bool {
        OuiPrefix.isLocallyAdministered(mac) && OuiPrefix.vendor(forMAC: mac) == nil
    }

    /// Whether a device is worth showing. Wiretap drops multicast and loopback; it drops
    /// link-local too, which for `ndp` would drop the entire table, so those stay here
    /// with `isLinkLocal` set and the app layer decides.
    public static func lanVisible(_ device: LanDevice) -> Bool {
        !device.isMulticast && !device.isLoopback
    }

    /// Devices not seen for `interval` — Wiretap flips those to offline in its scan loop.
    public static func stale(_ devices: [LanDevice], olderThan interval: TimeInterval, now: Date = Date()) -> [LanDevice] {
        devices.filter { now.timeIntervalSince($0.lastSeen) > interval }
    }

    /// The complement of `stale`: devices seen within the last `interval`, i.e. the ones a
    /// device list should still show as present.
    public static func recent(_ devices: [LanDevice], within interval: TimeInterval, now: Date = Date()) -> [LanDevice] {
        devices.filter { now.timeIntervalSince($0.lastSeen) <= interval }
    }

    // MARK: arp -a

    /// macOS `arp -a` text:
    /// `? (192.168.1.254) at 0:1c:42:ab:cd:ef on en14 ifscope [ethernet]`
    /// `printer.local (192.168.1.40) at 3c:22:fb:1a:2b:3c on en0 ifscope [ethernet]`
    /// `? (192.168.1.87) at (incomplete) on en0 ifscope [ethernet]`
    /// `? (192.168.1.5) at aa:bb:cc:dd:ee:ff on en0 [ethernet] published`
    /// The unparenthesised Windows/BSD column form (`192.168.1.5  aa-bb-cc-dd-ee-ff  static`)
    /// parses through the same path, because `arp -a` differs by OS, not just locale.
    public static func parseArpTable(_ text: String, at now: Date = Date()) -> LanTableParse {
        var result = LanTableParse()
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            result.lineCount += 1
            let lower = line.lowercased()
            if lower.contains("incomplete") || lower.contains("no ether") {
                result.incompleteCount += 1
                result.skippedLines.append(line)
                continue
            }
            var hostname: String?
            var hostToken = line
            // Where the MAC is searched: after the `(ip)` group when there is one, so a
            // hostname that happens to look like a MAC (`aa-bb-cc-dd-ee-ff.lan`) is not read as one.
            var macSearch = line
            if let open = line.firstIndex(of: "("), let close = line.firstIndex(of: ")"), open < close {
                let name = String(line[..<open]).trimmingCharacters(in: .whitespaces)
                hostname = (name.isEmpty || name == "?") ? nil : name
                hostToken = String(line[line.index(after: open)..<close])
                macSearch = String(line[line.index(after: close)...])
            }
            guard let ip = IPAddress(hostToken) ?? firstAddress(in: line) else { continue }  // header/continuation line
            guard let mac = firstMAC(in: macSearch) else {
                result.ipWithoutMACCount += 1
                result.skippedLines.append(line)
                continue
            }
            let interface = interfaceAfter("on", in: line)
            let flags = tableFlags(in: lower)
            if flags.contains("permanent") { result.permanentCount += 1 }
            result.devices.append(LanDevice(ip: ip.description, interface: interface, mac: mac, hostname: hostname,
                                            source: .arp, firstSeen: now, lastSeen: now, flags: flags))
            result.parsedCount += 1
        }
        return result
    }

    // MARK: ndp -a -n

    /// macOS `ndp -a -n` text (columns: Neighbor, Linklayer Address, Netif, Expire, St, Flgs):
    /// ```
    /// Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
    /// fe80::1%lo0                             (incomplete)         lo0 permanent R
    /// fe80::82a:f97c:f002:eeb1%en14           2:0:0:0:0:0         en14 permanent R
    /// fe80::2a3:45ff:fe67:89ab%en0            aa:bb:cc:dd:ee:ff   en0   1198s reachable
    /// ```
    /// The header line and the multicast groups (`ff02::1%en0`) are real output: the header
    /// is skipped, multicast entries parse and are flagged so the UI can filter them.
    public static func parseNDPTable(_ text: String, at now: Date = Date()) -> LanTableParse {
        var result = LanTableParse()
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            result.lineCount += 1
            let tokens = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard tokens.count >= 2, let neighbor = tokens.first else { continue }
            // ndp prints the scope as `%en0`; `inet_pton` rejects it, so strip it first.
            let parts = neighbor.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)
            let zone = parts.count > 1 && !parts[1].isEmpty ? String(parts[1]) : nil
            guard let address = IPAddress(String(parts[0])) else {
                continue  // column header
            }
            let lower = line.lowercased()
            if lower.contains("incomplete") || lower.contains("no ether") {
                result.incompleteCount += 1
                result.skippedLines.append(line)
                continue
            }
            guard let mac = OuiPrefix.canonicalMAC(tokens[1]) else {
                result.ipWithoutMACCount += 1
                result.skippedLines.append(line)
                continue
            }
            // Netif is the third column unless the Expire column is empty.
            let interface = (tokens.count > 2 ? tokens[2] : nil) ?? zone
            let flags = tableFlags(in: lower)
            if flags.contains("permanent") { result.permanentCount += 1 }
            result.devices.append(LanDevice(ip: address.description, interface: interface, mac: mac,
                                            source: .ndp, firstSeen: now, lastSeen: now, flags: flags))
            result.parsedCount += 1
        }
        return result
    }

    // MARK: merge

    /// Fold a fresh scan into the known list. Identity is the normalized IP.
    /// User data (`isTrusted`, `userLabel`) never moves; observations merge:
    /// firstSeen goes back, lastSeen moves forward, a more reliable source wins,
    /// and a vendor-assigned MAC replaces a randomized one (private MACs rotate,
    /// a real NIC's OUI does not).
    public static func merge(_ known: [LanDevice], _ discovered: [LanDevice], at now: Date = Date()) -> [LanDevice] {
        var byIP: [String: LanDevice] = [:]
        for device in known { byIP[device.id] = device }
        for fresh in discovered {
            guard let existing = byIP[fresh.id] else { byIP[fresh.id] = fresh; continue }
            byIP[fresh.id] = merge(existing, fresh, at: now)
        }
        // Stable, locale-independent order: compare address bytes (so IPv4 precedes IPv6,
        // which is what a device list wants anyway), then text for unparseable addresses.
        return byIP.values.sorted { lhs, rhs in
            let a = lhs.address?.bytes ?? [], b = rhs.address?.bytes ?? []
            if a != b { return a.lexicographicallyPrecedes(b) }
            return lhs.ip < rhs.ip
        }
    }

    public static func merge(_ known: LanDevice, _ fresh: LanDevice, at now: Date = Date()) -> LanDevice {
        var out = known
        out.firstSeen = min(known.firstSeen, fresh.firstSeen)
        out.lastSeen = max(known.lastSeen, fresh.lastSeen, now)
        out.source = fresh.source.reliability >= known.source.reliability ? fresh.source : known.source
        // A vendor-assigned MAC outranks a rotating private one; between two readings of
        // the same kind the newer one wins. When the old MAC is real and the new one is
        // private, keep the old: the private address is the one that changes under
        // iOS/Android/Windows privacy rotation.
        if let freshMAC = fresh.mac, freshMAC != known.mac {
            let knownIsPrivate = known.mac.map(isRandomizedMAC) ?? true
            if knownIsPrivate || !isRandomizedMAC(freshMAC) {
                out.mac = freshMAC
                out.vendor = OuiPrefix.vendor(forMAC: freshMAC)
            }
        }
        out.hostname = fresh.hostname ?? known.hostname
        out.interface = fresh.interface ?? known.interface
        out.flags = fresh.flags
        // User-editable fields are copied from the older record on purpose.
        out.isTrusted = known.isTrusted || fresh.isTrusted
        out.userLabel = known.userLabel ?? fresh.userLabel
        return out
    }

    // MARK: scanning helpers

    /// Longest MAC-looking run in a line, normalized. Wiretap's regex allows 1–2 hex
    /// digits per octet; this walks each token's prefixes so `…:c1:3` still parses.
    static func firstMAC(in line: String) -> String? {
        for raw in line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "," || $0 == "(" }) {
            var token = String(raw)
            while let last = token.last, !last.isHexDigit && last != ":" && last != "-" { token.removeLast() }
            var candidate = Substring(token)
            while candidate.count >= 11 {
                if let mac = OuiPrefix.canonicalMAC(String(candidate)) { return mac }
                candidate = candidate.dropLast()
            }
        }
        return nil
    }

    static func firstAddress(in line: String) -> IPAddress? {
        for raw in line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "(" || $0 == ")" }) {
            if let address = IPAddress(String(raw)) { return address }
        }
        return nil
    }

    /// The `on <interface>` scope of a macOS arp line.
    static func interfaceAfter(_ keyword: String, in line: String) -> String? {
        let parts = line.split(separator: " ", omittingEmptySubsequences: true)
        guard let index = parts.firstIndex(where: { $0.lowercased() == keyword }), parts.indices.contains(index + 1) else { return nil }
        let name = String(parts[index + 1])
        return name.allSatisfy { $0.isLetter || $0.isNumber } ? name : nil
    }

    /// Entry flags and state words from the table's trailing columns.
    static func tableFlags(in lowerLine: String) -> [String] {
        let known = ["permanent", "published", "static", "dynamic", "temp", "reject", "blackhole",
                     "reachable", "stale", "delay", "probe", "cached", "cloned", "ifscope"]
        var found: [String] = []
        for token in lowerLine.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "[" || $0 == "]" }) {
            let t = String(token)
            if known.contains(t) { found.append(t) }
        }
        // ndp's flag letters (R = router flag) sit alone in their column.
        for token in lowerLine.split(whereSeparator: { $0 == " " || $0 == "\t" })
        where token.count == 1 && token.allSatisfy(\.isLetter) && !found.contains(String(token)) {
            found.append(String(token))
        }
        return found
    }
}
