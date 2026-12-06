import Foundation

/// Display formatting shared by every screen: pure, locale-independent, decimal SI units.
public enum Formatting {
    /// Decimal (1000-based) units: "0 B", "88 KB", "2.4 MB".
    public static func bytes(_ value: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB", "PB"]
        var v = Double(value)
        var i = 0
        while v >= 1000, i < units.count - 1 { v /= 1000; i += 1 }
        let digits: Int
        switch i {
        case 0, 1: digits = 0
        case 2: digits = v < 100 ? 1 : 0
        default: digits = v < 10 ? 2 : (v < 100 ? 1 : 0)
        }
        return String(format: "%.\(digits)f", v) + " " + units[i]
    }

    public static func rate(_ bytesPerSecond: Double) -> String {
        bytes(UInt64(max(0, bytesPerSecond))) + "/s"
    }

    public static func rateParts(_ bytesPerSecond: Double) -> (value: String, unit: String) {
        let s = rate(bytesPerSecond)
        let parts = s.split(separator: " ", maxSplits: 1).map(String.init)
        return (parts[0], parts.count > 1 ? parts[1] : "")
    }

    /// "now", "2 min", "3 h", "94 d". `nil` renders as "Never".
    public static func relativeTime(from date: Date?, to now: Date = Date(), nowLabel: String = "now") -> String {
        guard let date else { return "Never" }
        let s = max(0, now.timeIntervalSince(date))
        switch s {
        case ..<60: return nowLabel
        case ..<3600: return "\(Int(s / 60)) min"
        case ..<86_400: return "\(Int(s / 3600)) h"
        default: return "\(Int(s / 86_400)) d"
        }
    }

    public static func count(_ n: Int) -> String {
        let digits = String(abs(n))
        var out = ""
        for (i, ch) in digits.reversed().enumerated() {
            if i > 0, i % 3 == 0 { out.append(",") }
            out.append(ch)
        }
        return (n < 0 ? "-" : "") + String(out.reversed())
    }

    /// "12 Oct" (same year) or "12 Oct 2025". `nil` renders as "Unknown".
    public static func shortDate(_ date: Date?, now: Date = Date(), calendar: Calendar = .current) -> String {
        guard let date else { return "Unknown" }
        let f = DateFormatter()
        f.calendar = calendar
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = calendar.isDate(date, equalTo: now, toGranularity: .year) ? "d MMM" : "d MMM yyyy"
        f.timeZone = calendar.timeZone
        return f.string(from: date)
    }
}

/// One catalog of well-known service names, used by every screen so a port reads the same everywhere.
public enum PortServices {
    private static let names: [UInt16: String] = [
        7: "echo", 19: "chargen", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time", 43: "whois",
        53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 79: "finger", 80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind",
        113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
        143: "imap", 161: "snmp", 162: "snmp-trap", 179: "bgp", 389: "ldap", 427: "slp", 443: "https", 445: "smb", 464: "kpasswd",
        465: "smtps", 500: "isakmp", 514: "syslog", 515: "lpd", 520: "rip", 543: "klogin", 548: "afp", 554: "rtsp",
        587: "submission", 593: "http-rpc", 631: "ipp", 636: "ldaps", 646: "ldp", 853: "dns-over-tls", 873: "rsync",
        989: "ftps-data", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql",
        1521: "oracle", 1701: "l2tp", 1723: "pptp", 1812: "radius", 1813: "radius-acct", 1883: "mqtt", 2049: "nfs",
        2082: "cpanel", 2181: "zookeeper", 2375: "docker", 2376: "docker-tls", 3000: "dev-server", 3128: "squid",
        3306: "mysql", 3389: "rdp", 3478: "stun", 3689: "daap", 4500: "ipsec-nat-t", 4789: "vxlan", 5004: "rtp",
        5060: "sip", 5061: "sips", 5222: "xmpp", 5223: "apns", 5228: "fcm", 5353: "mdns", 5355: "llmnr",
        5432: "postgres", 5672: "amqp", 5900: "vnc", 5938: "teamviewer", 6379: "redis", 6443: "kubernetes-api",
        6667: "irc", 6697: "ircs", 7000: "afs", 8000: "http-alt", 8008: "http-alt", 8080: "http-alt", 8081: "http-alt",
        8443: "https-alt", 8883: "mqtts", 9000: "http-alt", 9090: "prometheus", 9200: "elasticsearch", 9418: "git",
        11211: "memcached", 27017: "mongodb", 33434: "traceroute", 51820: "wireguard", 62078: "iphone-sync",
    ]

    public static func name(for port: UInt16) -> String? { names[port] }

    /// Every port of a service name ("dhcp" is 67 and 68), in order. Empty when the catalog has no such name.
    public static func ports(named name: String) -> [UInt16] {
        let wanted = name.lowercased()
        return names.filter { $0.value == wanted }.keys.sorted()
    }

    /// Every named service with its ports, by name.
    public static var catalog: [(name: String, ports: [UInt16])] {
        Dictionary(grouping: names, by: \.value).map { (name: $0.key, ports: $0.value.map(\.key).sorted()) }.sorted { $0.name < $1.name }
    }

    /// "443 (https)" for a port alone.
    public static func display(_ port: UInt16) -> String { name(for: port).map { "\(port) (\($0))" } ?? "\(port)" }

    /// "https (443 TCP)": the name first, then the number and protocol. A port without a name reads "8123 TCP".
    public static func display(_ port: UInt16, transport: String) -> String {
        name(for: port).map { "\($0) (\(port) \(transport))" } ?? "\(port) \(transport)"
    }
}
