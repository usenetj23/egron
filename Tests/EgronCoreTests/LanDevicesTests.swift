import Foundation
import Testing
@testable import EgronCore

// OUI lookup gets its own suite so `swift test --filter Oui` finds it: the prefix table is
// data, and a data regression should be runnable on its own.
@Suite("Oui prefix lookup")
struct OuiPrefixTests {
    @Test("Vendor lookup: curated Wiretap prefixes, any separator, any case")
    func ouiVendorLookup() {
        #expect(OuiPrefix.vendor(forMAC: "A4:C1:38:12:34:56") == "Apple")
        #expect(OuiPrefix.vendor(forMAC: "a4-c1-38-12-34-56") == "Apple")
        #expect(OuiPrefix.vendor(forMAC: "a4c138123456") == "Apple")
        #expect(OuiPrefix.vendor(forMAC: "18:C2:3C:00:00:00") == "Aqara (Lumi United)")
        #expect(OuiPrefix.vendor(forMAC: "B8:27:EB:AA:BB:CC") == "Raspberry Pi")
        // Only the first 24 bits are an assignment; the rest must not matter.
        #expect(OuiPrefix.vendor(forMAC: "50:C7:BF:00:00:01") == "TP-Link")
        // Not in the curated subset at all.
        #expect(OuiPrefix.vendor(forMAC: "00:11:22:33:44:55") == nil)
        // Not MACs.
        #expect(OuiPrefix.vendor(forMAC: "not a mac") == nil)
        #expect(OuiPrefix.vendor(forMAC: "") == nil)
        #expect(OuiPrefix.entryCount > 250)
    }

    @Test("macOS prints unpadded octets; canonicalMAC zero-pads instead of failing")
    func canonicalMAC() {
        #expect(OuiPrefix.canonicalMAC("be:18:9d:a0:c1:3") == "BE:18:9D:A0:C1:03")
        #expect(OuiPrefix.canonicalMAC("2:0:0:0:0:0") == "02:00:00:00:00:00")
        #expect(OuiPrefix.canonicalMAC("00-11-22-33-44-55") == "00:11:22:33:44:55")
        #expect(OuiPrefix.canonicalMAC("A4:C1:38:AB:CD:EF") == "A4:C1:38:AB:CD:EF")
        #expect(OuiPrefix.canonicalMAC("fe80::1") == nil)
        #expect(OuiPrefix.canonicalMAC("192.168.1.1") == nil)
        #expect(OuiPrefix.canonicalMAC("GG:HH:II:JJ:KK:LL") == nil)
    }

    @Test("Private MAC heuristic: locally-administered bit plus no vendor match")
    func privateMAC() {
        // 0x3E has the U/L bit set; A4:C1:38 (Apple) does not.
        #expect(OuiPrefix.isLocallyAdministered("3e:12:34:56:78:9a"))
        #expect(!OuiPrefix.isLocallyAdministered("A4:C1:38:56:78:9a"))
        #expect(LanDevices.isRandomizedMAC("3e:12:34:56:78:9a"))
        #expect(!LanDevices.isRandomizedMAC("A4:C1:38:56:78:9a"))
        // A non-locally-administered prefix that is simply unknown stays "vendor unknown".
        #expect(!LanDevices.isRandomizedMAC("00:11:22:33:44:55"))
    }
}

@Suite("LAN devices")
struct LanDevicesTests {
    private let seen = Date(timeIntervalSince1970: 1_800_000_000)

    // MARK: arp -a

    /// Real macOS shapes. `arp -a` was run on this machine while writing the test and
    /// printed nothing (empty table, exit 0), so the entries below are the documented
    /// `arp(8)` / Wiretap `arp_scanner.py` shapes: `? (ip) at <mac> on <if> ifscope
    /// [ethernet]`, a resolved hostname in place of `?`, `(incomplete)` / `(no ether)` for
    /// unresolved entries, `permanent` / `published` flags, and the unparenthesised
    /// Windows/BSD column form.
    @Test("arp -a text parses, and skipped lines are counted not swallowed")
    func arpTable() throws {
        let text = """
        ? (192.168.1.254) at 0:1c:42:ab:cd:ef on en14 ifscope [ethernet]
        printer.local (192.168.1.40) at 3c:22:fb:1a:2b:3c on en0 ifscope [ethernet]
        ? (192.168.1.87) at (incomplete) on en0 ifscope [ethernet]
        ? (192.168.1.99) at (no ether) on en0 ifscope [ethernet]
        ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 permanent [ethernet]
        ? (192.168.1.60) at be:18:9d:a0:c1:3 on en0 ifscope [ethernet]
        ? (192.168.1.70) at aa:bb:cc:dd:ee:ff on en0 [ethernet] published
        192.168.1.71  a4-c1-38-12-34-56  static
        ? (192.168.1.72) at  on en0 ifscope [ethernet]
        """
        let parsed = LanDevices.parseArpTable(text, at: seen)
        #expect(parsed.lineCount == 9)
        #expect(parsed.parsedCount == 6)
        #expect(parsed.incompleteCount == 2)
        #expect(parsed.ipWithoutMACCount == 1)
        #expect(parsed.skippedLines.count == 3)
        #expect(parsed.skippedLines.contains { $0.contains("192.168.1.87") })

        let byIP = Dictionary(uniqueKeysWithValues: parsed.devices.map { ($0.ip, $0) })
        let gateway = try #require(byIP["192.168.1.254"])
        #expect(gateway.mac == "00:1C:42:AB:CD:EF")
        #expect(gateway.interface == "en14")
        #expect(gateway.hostname == nil)
        #expect(gateway.flags.contains("ifscope"))

        let printer = try #require(byIP["192.168.1.40"])
        #expect(printer.hostname == "printer.local")
        #expect(printer.displayName == "printer.local")
        #expect(printer.vendor == nil)   // 3C:22:FB is not in the curated subset

        // Unpadded octets survive: the entry parses, and its unknown locally-administered
        // prefix reads as a private address rather than as a vendor-less device.
        let unpadded = try #require(byIP["192.168.1.60"])
        #expect(unpadded.mac == "BE:18:9D:A0:C1:03")
        #expect(unpadded.isRandomizedMAC)
        #expect(unpadded.vendorSummary == "Private address")

        let multicast = try #require(byIP["224.0.0.251"])
        #expect(multicast.isMulticast)
        #expect(multicast.isPermanent)
        #expect(!LanDevices.lanVisible(multicast))
        #expect(LanDevices.lanVisible(printer))

        let published = try #require(byIP["192.168.1.70"])
        #expect(published.flags.contains("published"))

        let windowsRow = try #require(byIP["192.168.1.71"])
        #expect(windowsRow.mac == "A4:C1:38:12:34:56")
        #expect(windowsRow.vendor == "Apple")
        #expect(windowsRow.source == .arp)
        #expect(windowsRow.firstSeen == seen && windowsRow.lastSeen == seen)
    }

    // MARK: ndp -a -n

    /// The header and the first five entries are verbatim `ndp -a -n` output captured on
    /// this Mac (a machine whose neighbour cache holds only permanent IPv6 entries). The
    /// dynamic `en0` row is added because this cache had no ageing entry: the column shape
    /// is the real one, the values are not.
    @Test("ndp -a -n text parses: zones, incomplete rows, permanent flags, v6 addresses")
    func ndpTable() throws {
        let text = """
        Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
        fe80::1%lo0                             (incomplete)         lo0 permanent R
        fe80::82a:f97c:f002:eeb1%en14           2:0:0:0:0:0         en14 permanent R
        fe80::d887:ecff:fe32:3b90%llw0          2:0:0:0:0:0         llw0 permanent R
        fe80::938c:720e:1a20:45d%utun0          (incomplete)       utun0 permanent R
        fe80::7ab:27d2:bd82:3895%utun1          (incomplete)       utun1 permanent R
        fe80::a6c1:38ff:fe3c:754%en0            a4:c1:38:3c:75:4   en0   1198s reachable
        """
        let parsed = LanDevices.parseNDPTable(text, at: seen)
        #expect(parsed.lineCount == 7)
        #expect(parsed.parsedCount == 3)
        #expect(parsed.incompleteCount == 3)
        #expect(parsed.permanentCount == 2)
        #expect(parsed.ipWithoutMACCount == 0)

        let byIP = Dictionary(uniqueKeysWithValues: parsed.devices.map { ($0.ip, $0) })
        let link = try #require(byIP["fe80::82a:f97c:f002:eeb1"])
        #expect(link.interface == "en14")
        #expect(link.mac == "02:00:00:00:00:00")
        #expect(link.isIPv6)
        #expect(link.isLinkLocal)
        #expect(link.isPermanent)
        #expect(link.isRandomizedMAC)
        #expect(link.flags.contains("r"))   // ndp router flag, lowercased

        let apple = try #require(byIP["fe80::a6c1:38ff:fe3c:754"])
        #expect(apple.vendor == "Apple")
        #expect(apple.isPermanent == false)
        #expect(apple.isRandomizedMAC == false)
        #expect(apple.displayName == "Apple")

        // The zone is scope, not part of the address.
        #expect(!parsed.devices.contains { $0.ip == "fe80::1" })
        #expect(parsed.devices.allSatisfy { !$0.ip.contains("%") })
        #expect(byIP["fe80::d887:ecff:fe32:3b90"]?.interface == "llw0")
    }

    // MARK: merge

    @Test("Merging a scan keeps user data, moves lastSeen, and fills in the vendor")
    func mergeKeepsUserData() throws {
        let known = LanDevice(ip: "192.168.1.10", mac: "A4:C1:38:AA:BB:CC", source: .dns,
                              firstSeen: seen.addingTimeInterval(-3_600), lastSeen: seen.addingTimeInterval(-600),
                              isTrusted: true, userLabel: "Nadia's iPhone")
        let fresh = LanDevice(ip: "192.168.1.10", interface: "en0", mac: "A4:C1:38:AA:BB:CC",
                              hostname: "iphone.local", source: .arp, firstSeen: seen)
        let merged = LanDevices.merge([known], [fresh], at: seen)
        #expect(merged.count == 1)
        let device = try #require(merged.first)
        #expect(device.userLabel == "Nadia's iPhone")
        #expect(device.isTrusted)
        #expect(device.source == .arp)                      // the kernel table beats DNS
        #expect(device.firstSeen == seen.addingTimeInterval(-3_600))
        #expect(device.lastSeen == seen)
        #expect(device.vendor == "Apple")
        #expect(device.hostname == "iphone.local")
        #expect(device.displayName == "Nadia's iPhone")
    }

    @Test("A vendor MAC is kept over a rotating private one, and vice versa")
    func macPreference() {
        let realFirst = LanDevice(ip: "192.168.1.11", mac: "A4:C1:38:AA:BB:CC", source: .arp, firstSeen: seen)
        let rotated = LanDevice(ip: "192.168.1.11", mac: "3e:11:22:33:44:55", source: .arp, firstSeen: seen)
        #expect(LanDevices.merge(realFirst, rotated, at: seen).mac == "A4:C1:38:AA:BB:CC")
        // The other way round: the first observation was private, so a real NIC address
        // replaces it and the vendor fills in.
        let upgraded = LanDevices.merge(rotated, realFirst, at: seen)
        #expect(upgraded.mac == "A4:C1:38:AA:BB:CC")
        #expect(upgraded.vendor == "Apple")
        #expect(upgraded.isRandomizedMAC == false)
    }

    @Test("Merge output is deterministic and keeps devices the scan did not see")
    func mergeOrdering() throws {
        let known = [LanDevice(ip: "192.168.1.254", mac: "20:E5:2A:11:22:33", source: .arp, firstSeen: seen),
                     LanDevice(ip: "10.0.0.5", source: .manual, firstSeen: seen, isTrusted: true)]
        let fresh = [LanDevice(ip: "192.168.1.40", mac: "3C:22:FB:11:22:33", source: .ndp, firstSeen: seen)]
        let merged = LanDevices.merge(known, fresh, at: seen)
        #expect(merged.map(\.ip) == ["10.0.0.5", "192.168.1.40", "192.168.1.254"])
        let manual = try #require(merged.first)
        #expect(manual.vendor == nil)
        #expect(manual.isTrusted)
        #expect(merged.last?.vendor == "Netgear")
        #expect(manual.lastSeen == seen)
        // Absent from the scan, so it ages out rather than disappearing.
        let stale = LanDevices.stale(merged, olderThan: 300, now: seen.addingTimeInterval(600))
        #expect(stale.count == 3)
        #expect(LanDevices.stale(merged, olderThan: 300, now: seen).isEmpty)
    }

    @Test("Addresses normalize: zones dropped, IPv6 canonicalized")
    func normalize() {
        #expect(LanDevices.normalize(ip: "fe80::1%lo0") == "fe80::1")
        #expect(LanDevices.normalize(ip: "FE80::0A00:0000:0000:0001") == "fe80::a00:0:0:1")
        #expect(LanDevices.normalize(ip: "192.168.1.254") == "192.168.1.254")
        #expect(LanDevice(ip: "192.168.1.5", mac: "3e:aa:bb:cc:dd:ee").vendorSummary == "Private address")
        #expect(LanDevice(ip: "192.168.1.5", mac: "00:11:22:33:44:55").vendorSummary == "Vendor unknown")
    }
}
