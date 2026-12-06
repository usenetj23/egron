import Foundation

// MARK: - Provenance
//
// Lookup logic and the hand-picked prefix table ported from Wiretap's
// `backend/scanner/oui.py` (Wiretap is AGPL-3.0-or-later — attribution as agreed for the port);
// the consumer-vendor prefixes below are copied verbatim from Wiretap's bundled
// `oui_table.txt.gz`, an extract of the IEEE MA-L registry.
//
// Honest limit — this is a *curated subset*, not the registry. Wiretap ships the full
// ~40k-entry table as package data and loads it lazily; EgronCore links no data file,
// so this table holds the hand-picked Wiretap entries plus ~250 prefixes of the consumer
// vendors a home LAN actually contains (routers, phones, IoT). Every other real MAC
// returns `nil`, which the UI must render as "vendor unknown", never as "unknown vendor =
// suspicious". MA-L assignments are 24-bit only: newer 20-bit MA-M / 36-bit MA-S blocks
// (increasingly common on ESP32/Tuya-class devices) never match here either.

/// OUI → vendor name for the curated prefix set.
public enum OuiPrefix {
    /// 6 uppercase hex digits (the MA-L prefix) → vendor.
    static let table: [String: String] = [
    // Wiretap hand-picked table (backend/scanner/oui.py OUI_TABLE)
    "A4C138": "Apple", "F0DCE2": "Apple", "3C0754": "Apple", "8C8590": "Apple", "ACBC32": "Apple", "F82793": "Apple",
    "8CCE4E": "Samsung", "A0CBFD": "Samsung", "5425EA": "Samsung", "D87D76": "Samsung", "000C29": "Cisco",
    "001A2F": "Cisco", "1C1B0D": "Cisco", "44D9E7": "Cisco", "20E52A": "Netgear", "A021B7": "Netgear",
    "C03F0E": "Netgear", "50C7BF": "TP-Link", "B0487A": "TP-Link", "E894F6": "TP-Link", "F4F26D": "TP-Link",
    "10BF48": "ASUS", "107B44": "ASUS", "2C4D54": "ASUS", "B827EB": "Raspberry Pi", "DC8E95": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "8086F2": "Intel", "A4C3F0": "Intel", "58A023": "Intel", "00E04C": "Realtek",
    "70FC8F": "Freebox", "001D19": "Freebox", "F4CAE5": "Freebox", "14A9E3": "Orange", "A09169": "Orange",
    "449F51": "Bouygues", "EC43E6": "SFR", "2485B5": "SFR", "54600A": "Google", "F88FCA": "Google",
    "A47733": "Google", "A002DC": "Amazon", "FC65DE": "Amazon", "B47C9C": "Amazon", "5CAAFD": "Sonos",
    "B8E937": "Sonos", "7C1E52": "Microsoft", "28184D": "Microsoft", "00D9D1": "Sony", "F8D0AC": "Sony",
    // Apple
    "000393": "Apple", "000502": "Apple", "000A27": "Apple", "000A95": "Apple", "000D93": "Apple", "0010FA": "Apple", "001124": "Apple", "001451": "Apple", "0016CB": "Apple", "0017F2": "Apple",
    // Google
    "001A11": "Google", "00F620": "Google", "04006E": "Google", "04C8B0": "Google", "088BC8": "Google", "089E08": "Google",
    // Samsung
    "0000F0": "Samsung", "0007AB": "Samsung", "001247": "Samsung", "0012FB": "Samsung", "001377": "Samsung", "001599": "Samsung",
    "000278": "Samsung", "0015B9": "Samsung",
    // Xiaomi
    "009EC8": "Xiaomi", "00C30A": "Xiaomi", "00EC0A": "Xiaomi", "04106B": "Xiaomi", "04B167": "Xiaomi", "04C807": "Xiaomi",
    // Intel
    "0002B3": "Intel", "000347": "Intel", "000423": "Intel", "0007E9": "Intel", "000CF1": "Intel", "000E0C": "Intel",
    // ASRock
    "002522": "ASRock", "54FB66": "ASRock", "7085C2": "ASRock", "9C6B00": "ASRock",
    // Realtek
    "FC934E": "Realtek",
    // Espressif
    "004B12": "Espressif", "007007": "Espressif", "00FB4A": "Espressif", "048308": "Espressif", "04B247": "Espressif",
    // Tuya
    "00337A": "Tuya", "105A17": "Tuya", "10D561": "Tuya",
    // Amazon
    "007147": "Amazon", "008621": "Amazon", "00BB3A": "Amazon", "00F361": "Amazon",
    // Microsoft
    "0003FF": "Microsoft", "000D3A": "Microsoft", "00125A": "Microsoft", "00155D": "Microsoft", "0017FA": "Microsoft",
    // Nintendo
    "0009BF": "Nintendo", "001656": "Nintendo", "0017AB": "Nintendo", "00191D": "Nintendo",
    // Sonos
    "000E58": "Sonos", "347E5C": "Sonos", "38420B": "Sonos",
    // Logitech
    "001F20": "Logitech", "0881B2": "Logitech", "109497": "Logitech", "34885D": "Logitech",
    // TP-Link
    "000AEB": "TP-Link", "001478": "TP-Link", "0019E0": "TP-Link", "001D0F": "TP-Link", "002127": "TP-Link", "0023CD": "TP-Link",
    // Ubiquiti
    "00156D": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti", "0CEA14": "Ubiquiti",
    // Netgear
    "00095B": "Netgear", "000FB5": "Netgear", "00146C": "Netgear", "00184D": "Netgear", "001B2F": "Netgear",
    // ASUS
    "000C6E": "ASUS", "000EA6": "ASUS", "00112F": "ASUS", "0011D8": "ASUS", "0013D4": "ASUS",
    // Dell
    "00065B": "Dell", "000874": "Dell", "000BDB": "Dell", "000097": "Dell",
    // HPE
    "000B86": "HPE", "001438": "HPE",
    // Lenovo
    "10C595": "Lenovo", "809621": "Lenovo", "A41194": "Lenovo",
    // Huawei
    "001882": "Huawei", "001E10": "Huawei", "002568": "Huawei", "00259E": "Huawei", "002EC7": "Huawei", "0034FE": "Huawei",
    // Cisco
    "00000C": "Cisco", "000142": "Cisco", "000143": "Cisco", "000163": "Cisco", "000164": "Cisco", "000196": "Cisco",
    // Raspberry Pi
    "28CDC1": "Raspberry Pi", "2CCF67": "Raspberry Pi", "88A29E": "Raspberry Pi", "98FE54": "Raspberry Pi",
    // Arduino
    "A8610A": "Arduino",
    // Philips
    "00054E": "Philips", "E8C1D7": "Philips", "00095C": "Philips",
    // Aqara (Lumi United)
    "18C23C": "Aqara (Lumi United)", "54EF44": "Aqara (Lumi United)",
    // Shelly
    "8400EC": "Shelly",
    // Nuki
    "54D272": "Nuki",
    // Somfy
    "4CC206": "Somfy",
    // Sony
    "00014A": "Sony", "000AD9": "Sony", "000E07": "Sony", "000FDE": "Sony", "00041F": "Sony",
    // LG
    "001C62": "LG", "001E75": "LG", "001F6B": "LG", "001FE3": "LG",
    // Panasonic
    "001267": "Panasonic",
    // Linksys
    "000C41": "Linksys", "000E08": "Linksys", "00045A": "Linksys",
    // Belkin
    "00173F": "Belkin", "001CDF": "Belkin", "002275": "Belkin",
    // D-Link
    "00055D": "D-Link", "0080C8": "D-Link",
    // AVM (Fritz!Box)
    "00040E": "AVM (Fritz!Box)", "00150C": "AVM (Fritz!Box)", "001A4F": "AVM (Fritz!Box)",
    // Zyxel
    "001349": "Zyxel", "0019CB": "Zyxel", "0023F8": "Zyxel",
    // TRENDnet
    "0014D1": "TRENDnet", "3C8CF8": "TRENDnet",
    // ecobee
    "446132": "ecobee",
    // Nest Labs
    "18B430": "Nest Labs", "641666": "Nest Labs",
    // Hisense
    "08BA5F": "Hisense", "08D0B7": "Hisense",
    // Motorola
    "00047D": "Motorola", "001885": "Motorola", "001F92": "Motorola",
    // Nokia
    "00152A": "Nokia", "00192D": "Nokia", "00BD3A": "Nokia",
    // Garmin
    "00054F": "Garmin", "0C7E24": "Garmin",
    // Fitbit
    "1800DB": "Fitbit", "58A87B": "Fitbit",
    // Withings
    "0024E4": "Withings",
    // August
    "789C85": "August",
    // Honeywell
    "001E1E": "Honeywell",
    // Wyze
    "2CAA8E": "Wyze", "7C78B2": "Wyze",
    // Lutron
    "000FE7": "Lutron",
    // Signify (Philips Hue)
    "C42996": "Signify (Philips Hue)", "FC268C": "Signify (Philips Hue)",
    // Bose
    "000C8A": "Bose", "0452C7": "Bose",
    // Roku
    "000D4B": "Roku", "080581": "Roku", "105932": "Roku",
    // vivo
    "009CC0": "vivo", "041FB8": "vivo", "0823B2": "vivo",
    // OnePlus
    "2CA7EF": "OnePlus", "30BB7D": "OnePlus",
    // OPPO
    "00CAE0": "OPPO", "042405": "OPPO", "04DBD9": "OPPO",
    // Honor
    "00A307": "Honor", "047975": "Honor", "0884FB": "Honor",
    // Qualcomm
    "00A0C6": "Qualcomm", "649C81": "Qualcomm", "88124E": "Qualcomm",
    // Broadcom
    "000AF7": "Broadcom", "000DB6": "Broadcom",
    // MediaTek
    "000A00": "MediaTek", "000C43": "MediaTek",
    // Marvell
    "34800D": "Marvell", "5027E4": "Marvell",
    // Microchip
    "0004A3": "Microchip", "001EC0": "Microchip",
    // Nordic Semiconductor
    "007230": "Nordic Semiconductor", "F4CE36": "Nordic Semiconductor",
    // Texas Instruments
    "001237": "Texas Instruments", "00124B": "Texas Instruments", "0012D1": "Texas Instruments",
    // Cypress
    "00A050": "Cypress",
    // Silicon Laboratories
    "000B57": "Silicon Laboratories", "003C84": "Silicon Laboratories", "00BE44": "Silicon Laboratories",
    // Valve
    "E0319E": "Valve",
    // Meta
    "480560": "Meta", "509903": "Meta", "78C4FA": "Meta", "4857DD": "Meta",
    // Spotify
    "30E3D6": "Spotify",
    // Tesla
    "0C298F": "Tesla", "4CFCAA": "Tesla",
    // GoPro
    "044169": "GoPro", "045747": "GoPro",
    // DJI
    "3491F0": "DJI", "9C5A8A": "DJI",
    // Legrand
    "000474": "Legrand",
    // Schneider Electric
    "000054": "Schneider Electric", "00006C": "Schneider Electric",
    // Technicolor
    "2C301A": "Technicolor",
    // CommScope
    "0000C5": "CommScope", "0000CA": "CommScope",
    // Juniper
    "000585": "Juniper", "0010DB": "Juniper",
    // Fortinet
    "00090F": "Fortinet", "000CE6": "Fortinet",
    // Palo Alto
    "001B17": "Palo Alto", "00869C": "Palo Alto",
    // Sharp
    "00175C": "Sharp", "001CEE": "Sharp",
    // Toshiba
    "000039": "Toshiba", "E83A97": "Toshiba",
    // Humax
    "000378": "Humax",
    // Alibaba Cloud
    "188219": "Alibaba Cloud", "D896E0": "Alibaba Cloud",
    // IKEA
    "68EC8A": "IKEA",
    // Osram
    "841826": "Osram",
    // Netatmo
    "70EE50": "Netatmo",
    // TP Vision (Philips TV)
    "188ED5": "TP Vision (Philips TV)", "70AF24": "TP Vision (Philips TV)",
    // Freebox
    "0007CB": "Freebox"
    ]

    /// How many prefixes this build actually knows.
    public static var entryCount: Int { table.count }

    /// Canonical `"AA:BB:CC:DD:EE:FF"` from `"aa:bb:cc:dd:ee:ff"`, dashed, undotted or
    /// un-separated forms. macOS prints unpadded octets (`be:18:9d:a0:c1:3` — that single
    /// `3` is real, and Wiretap's regex allows 1–2 digits per octet for exactly this
    /// reason), so those are zero-padded rather than rejected.
    public static func canonicalMAC(_ mac: String) -> String? {
        var text = mac.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("0x") { text = String(text.dropFirst(2)) }
        // One separator style per string: ":" (macOS/Linux) or "-" (Windows arp output).
        // The other one, if present, is folded onto it rather than treated as a delimiter.
        let separator: Character = text.contains("-") ? "-" : ":"
        let body = text.replacingOccurrences(of: (separator == "-" ? ":" : "-"), with: String(separator))
        var octets = body.split(separator: separator, omittingEmptySubsequences: false)
        if octets.count == 1, octets[0].count == 12, octets[0].allSatisfy(\.isHexDigit) {
            let flat = octets[0]
            octets = stride(from: 0, to: 12, by: 2).map { offset in
                let start = flat.index(flat.startIndex, offsetBy: offset)
                return flat[start..<flat.index(start, offsetBy: 2)]
            }
        }
        guard octets.count == 6, octets.allSatisfy({ (1...2).contains($0.count) && $0.allSatisfy(\.isHexDigit) }) else { return nil }
        return octets.map { octet in octet.count == 1 ? "0\(octet.uppercased())" : octet.uppercased() }
            .joined(separator: ":")
    }

    /// The 6-hex-digit MA-L prefix of a MAC, or nil when the string is not a MAC.
    public static func prefix(ofMAC mac: String) -> String? {
        guard let canonical = canonicalMAC(mac) else { return nil }
        return String(canonical.prefix(8).replacingOccurrences(of: ":", with: ""))
    }

    /// Vendor for a MAC address string, or nil when the prefix is not in the curated table
    /// (which includes every locally-administered/randomized address — see `isLocallyAdministered`).
    public static func vendor(forMAC mac: String) -> String? {
        prefix(ofMAC: mac).flatMap { table[$0] }
    }

    /// Locally-administered address: the U/L bit (bit 1 of the first octet) is set.
    /// iOS, Android and recent Windows use these for private Wi-Fi MACs, so no OUI will
    /// ever match and the device list has to say "private address", not "unknown vendor".
    public static func isLocallyAdministered(_ mac: String) -> Bool {
        guard let canonical = canonicalMAC(mac) else { return false }
        guard let first = UInt8(canonical.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }
}
