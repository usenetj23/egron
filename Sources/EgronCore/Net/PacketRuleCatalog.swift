import Foundation

/// Ready packet rules for saved captures, written for Egron in the supported subset of the Suricata language.
public enum PacketRuleCatalog {
    public struct Entry: Sendable, Identifiable, Hashable {
        public var sid: Int
        public var name: String
        public var group: String
        public var line: String
        public var id: Int { sid }
    }

    public static let all: [Entry] = [
        entry(1, "Passwords", "HTTP Basic authentication", "tcp any any -> any any", #"content:"Authorization|3a| Basic "; nocase"#, 1),
        entry(2, "Passwords", "Password in an unencrypted form post", "tcp any any -> any 80", #"content:"POST "; depth:5; content:"password="; nocase"#, 1),
        entry(3, "Passwords", "FTP password", "tcp any any -> any 21", #"content:"PASS "; depth:5"#, 1),
        entry(4, "Passwords", "POP3 password", "tcp any any -> any 110", #"content:"PASS "; depth:5"#, 1),
        entry(5, "Passwords", "Private key sent unencrypted", "tcp any any -> any any", #"content:"-----BEGIN"; content:"PRIVATE KEY-----"; distance:0"#, 1),
        entry(6, "Unencrypted services", "Telnet", "tcp any any -> any 23", "", 2),
        entry(7, "Unencrypted services", "FTP", "tcp any any -> any 21", "", 3),
        entry(8, "Remote access", "Remote Desktop to the internet", "tcp any any -> $EXTERNAL_NET 3389", "", 2),
        entry(9, "Remote access", "VNC to the internet", "tcp any any -> $EXTERNAL_NET 5900:5905", "", 2),
        entry(10, "Remote access", "TeamViewer", "tcp any any -> $EXTERNAL_NET 5938", "", 3),
        entry(11, "Remote access", "AnyDesk", "tcp any any -> $EXTERNAL_NET 6568", "", 3),
        entry(12, "Exposure", "File sharing (SMB) to the internet", "tcp any any -> $EXTERNAL_NET 445", "", 1),
        entry(13, "Exposure", "UPnP discovery to the internet", "udp any any -> $EXTERNAL_NET 1900", "", 2),
        entry(14, "Name lookups", "Unencrypted DNS to the internet", "udp any any -> $EXTERNAL_NET 53", "", 3),
        entry(15, "Name lookups", "DNS over TLS", "tcp any any -> $EXTERNAL_NET 853", "", 3),
        entry(16, "Malware", "Mining pool protocol", "tcp any any -> any any", #"content:"mining.subscribe""#, 1),
        entry(17, "Malware", "Common reverse shell port", "tcp any any -> $EXTERNAL_NET [4444,31337]", "", 2),
        entry(18, "Malware", "Large ping payload", "icmp any any -> $EXTERNAL_NET any", "itype:8; dsize:>512", 2),
        entry(19, "Anonymity", "Tor default ports", "tcp any any -> $EXTERNAL_NET [9001,9030]", "", 3),
        entry(20, "Tools", "curl over unencrypted HTTP", "tcp any any -> any 80", #"content:"User-Agent|3a| curl/"; nocase"#, 3),
    ]

    public static var groups: [String] {
        var seen: [String] = []
        for entry in all where !seen.contains(entry.group) { seen.append(entry.group) }
        return seen
    }

    public static func text(enabled: Set<Int>) -> String {
        all.filter { enabled.contains($0.sid) }.map(\.line).joined(separator: "\n")
    }

    /// Local rule numbers start at 1000000 by convention.
    private static func entry(_ n: Int, _ group: String, _ name: String, _ header: String, _ options: String, _ priority: Int) -> Entry {
        let sid = 1_000_000 + n
        let middle = options.isEmpty ? "" : "\(options); "
        return Entry(sid: sid, name: name, group: group,
                     line: "alert \(header) (msg:\"\(name)\"; \(middle)priority:\(priority); sid:\(sid);)")
    }
}
