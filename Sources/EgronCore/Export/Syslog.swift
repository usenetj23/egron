import Foundation
import Network

public enum SyslogFormat: String, Codable, CaseIterable, Sendable {
    case rfc3164, cef

    public var title: String { self == .cef ? "CEF" : "RFC 3164" }

    /// One datagram for one finding. Remote parties choose parts of these strings, so line breaks and control
    /// characters never pass through.
    public func message(_ alert: SecurityAlert, host: String, now: Date? = nil) -> String {
        func clean(_ value: String) -> String {
            String(value.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : Character($0) }.prefix(512))
        }
        switch self {
        case .rfc3164:
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = "MMM d HH:mm:ss"
            var stamp = formatter.string(from: now ?? alert.occurredAt)
            // The day of the month is padded with a space, not a zero.
            if stamp.split(separator: " ")[1].count == 1 { stamp.insert(" ", at: stamp.index(stamp.startIndex, offsetBy: 4)) }
            let name = host.map { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") ? $0 : "-" }
            return "<134>\(stamp) \(String(name)) Egron: egron_id=\(clean(alert.id)) severity=\(alert.severity.rawValue) "
                + "kind=\(alert.kind.rawValue) entity=\(clean(alert.entity)) msg=\(clean(alert.message))"
        case .cef:
            func header(_ value: String) -> String {
                clean(value).replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "|", with: "\\|")
            }
            func ext(_ value: String) -> String {
                clean(value).replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "=", with: "\\=")
            }
            let severity = alert.severity == .critical ? 9 : alert.severity == .warning ? 6 : 3
            return "CEF:0|Egron|Egron|1|\(alert.kind.rawValue)|\(header(alert.kind.title))|\(severity)|"
                + "externalId=\(ext(alert.id)) dhost=\(ext(alert.entity)) rt=\(Int(alert.occurredAt.timeIntervalSince1970 * 1000)) "
                + "sproc=\(ext(alert.appNames.joined(separator: ", "))) msg=\(ext(alert.message))"
        }
    }
}

/// The syslog server, written as `host` or `host:port`.
public struct SyslogTarget: Sendable, Equatable {
    public var host: String
    public var port: UInt16

    public init?(_ text: String) {
        let parts = text.trimmingCharacters(in: .whitespaces).split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        guard parts.count <= 2, let host = parts.first, IPAddress(host) != nil || DomainName.isValid(host) else { return nil }
        let port = parts.count == 2 ? UInt16(parts[1]) : 514
        guard let port, port != 0 else { return nil }
        self.host = host; self.port = port
    }

    /// Fire and forget over UDP, as syslog does: a lost datagram is not retried.
    public func send(_ messages: [String]) {
        guard let port = NWEndpoint.Port(rawValue: port) else { return }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .udp)
        connection.start(queue: .global(qos: .utility))
        for (index, message) in messages.enumerated() {
            let isLast = index == messages.count - 1
            connection.send(content: Data(message.utf8), completion: .contentProcessed { _ in
                if isLast { connection.cancel() }
            })
        }
    }
}
