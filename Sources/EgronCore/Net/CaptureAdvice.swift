import Foundation

/// What is worth doing about a capture, worked out from what it holds. Plain observations, no verdicts it cannot back.
public struct CaptureAdvice: Sendable, Identifiable, Hashable {
    public enum Level: Int, Sendable, Comparable {
        case act, check, note
        public static func < (lhs: Level, rhs: Level) -> Bool { lhs.rawValue < rhs.rawValue }
    }

    public var level: Level
    public var title: String
    public var detail: String
    /// The remote address the advice is about, when there is one.
    public var address: String?
    public var host: String?
    public var port: UInt16?
    /// Whether denying the server is a sensible answer.
    public var suggestsBlock = false
    public var id: String { "\(title)|\(address ?? "")|\(port ?? 0)" }

    private static let cleartextPorts: [UInt16: String] = [21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP"]
    static let manyConnections = 20
    static let manyFailures = 5

    public static func evaluate(sessions: [CaptureSession], signals: [PayloadSignal] = [],
                                matches: [PacketRuleSet.Match] = []) -> [CaptureAdvice] {
        var out: [CaptureAdvice] = []

        func session(for address: String) -> CaptureSession? { sessions.first { $0.serverIP == address } }

        for match in matches.prefix(20) {
            let address = sessions.first { match.destination.hasPrefix($0.serverIP + ":") }?.serverIP
            out.append(CaptureAdvice(level: match.priority <= 2 ? .act : .check, title: "Rule matched: \(match.message)",
                                     detail: match.line, address: address, host: address.flatMap { session(for: $0)?.host },
                                     suggestsBlock: match.priority <= 2))
        }
        for signal in signals where signal.kind == .c2Fingerprint || signal.kind == .stratum || signal.kind == .icmpTunnel {
            out.append(CaptureAdvice(level: .act, title: "\(signal.kind.title) toward \(signal.dstIP)", detail: signal.detail,
                                     address: signal.dstIP, host: session(for: signal.dstIP)?.host, suggestsBlock: true))
        }

        let groups = Dictionary(grouping: sessions.filter { $0.kind != .icmp && $0.kind != .dns }) { "\($0.serverIP)|\($0.serverPort)" }
        for group in groups.values.sorted(by: { ($1.count, $0[0].serverIP) < ($0.count, $1[0].serverIP) }) {
            let first = group[0]
            let name = group.lazy.compactMap(\.host).first ?? first.serverIP
            let local = IPAddress(first.serverIP)?.isLocalNetwork ?? false
            if let service = cleartextPorts[first.serverPort], group.contains(where: { $0.kind != .tls }), !local {
                out.append(CaptureAdvice(level: .check, title: "Unencrypted \(service) to \(name)",
                                         detail: "Anyone on the way can read it. Use the encrypted version of the service, or block this one.",
                                         address: first.serverIP, host: first.host, port: first.serverPort, suggestsBlock: true))
            }
            let failures = group.filter(\.failed).count
            if failures >= manyFailures {
                out.append(CaptureAdvice(level: .check, title: "\(failures) failed connections to \(name)",
                                         detail: "Resets or no reply on port \(first.serverPort). The service may be down or filtered on the way.",
                                         address: first.serverIP, host: first.host, port: first.serverPort))
            } else if group.count >= manyConnections {
                out.append(CaptureAdvice(level: .note, title: "\(group.count) separate connections to \(name)",
                                         detail: "Port \(first.serverPort). Mail and sync clients often reconnect like this. If you do not expect it, check which app opens them.",
                                         address: first.serverIP, host: first.host, port: first.serverPort))
            }
        }
        let missing = sessions.filter { $0.kind == .dns && $0.failed }.count
        if missing >= manyFailures {
            out.append(CaptureAdvice(level: .note, title: "\(missing) DNS lookups failed",
                                     detail: "Filter the sessions by Errors to see which names were asked for."))
        }
        return out.enumerated().sorted { ($0.element.level, $0.offset) < ($1.element.level, $1.offset) }.map(\.element)
    }
}
