import CryptoKit
import Foundation

public enum AlertExportFormat: String, CaseIterable, Sendable {
    case csv, json, stix, ecs, yaraL

    public var title: String {
        switch self {
        case .csv: "CSV"
        case .json: "JSON"
        case .stix: "STIX 2.1"
        case .ecs: "ECS (JSON Lines)"
        case .yaraL: "YARA-L"
        }
    }
    public var fileExtension: String {
        switch self {
        case .csv: "csv"
        case .json, .stix: "json"
        case .ecs: "ndjson"
        case .yaraL: "yaral"
        }
    }
}

/// Writes the findings of the Alerts feed in the formats security tools read.
public enum AlertExport {
    public static func data(_ alerts: [SecurityAlert], as format: AlertExportFormat, now: Date = Date()) -> Data {
        switch format {
        case .csv: Data(csv(alerts).utf8)
        case .json: json(alerts)
        case .stix: stix(alerts, now: now)
        case .ecs: ecs(alerts)
        case .yaraL: Data(yaraL(alerts).utf8)
        }
    }

    private static func iso(_ date: Date) -> String { date.formatted(.iso8601) }

    private static func csv(_ alerts: [SecurityAlert]) -> String {
        func field(_ value: String) -> String {
            // A leading =, +, - or @ would run as a formula in a spreadsheet; remote hosts choose some of these strings.
            let safe = value.first.map { "=+-@\t\r".contains($0) } == true ? "'" + value : value
            guard safe.contains(where: { ",\"\r\n".contains($0) }) else { return safe }
            return "\"" + safe.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        let rows = alerts.map { a in
            [iso(a.occurredAt), a.severity.rawValue, a.kind.rawValue, a.entity, a.appNames.joined(separator: "; "), a.message]
                .map(field).joined(separator: ",")
        }
        return (["time,severity,kind,entity,apps,message"] + rows).joined(separator: "\r\n") + "\r\n"
    }

    private static func json(_ alerts: [SecurityAlert]) -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return (try? encoder.encode(alerts)) ?? Data("[]".utf8)
    }

    /// The alerts about a remote host or address, the only ones an indicator can describe.
    private static func hostAlerts(_ alerts: [SecurityAlert]) -> [(SecurityAlert, address: IPAddress?)] {
        alerts.compactMap { a in
            guard a.kind.entityIsHost else { return nil }
            let address = IPAddress(a.entity)
            guard address != nil || DomainName.isValid(a.entity) else { return nil }
            return (a, address)
        }
    }

    /// The same finding keeps its identifier across exports.
    private static func uuid(_ seed: String) -> String {
        var bytes = Array(SHA256.hash(data: Data(seed.utf8)).prefix(16))
        bytes[6] = bytes[6] & 0x0F | 0x50
        bytes[8] = bytes[8] & 0x3F | 0x80
        return NSUUID(uuidBytes: bytes).uuidString.lowercased()
    }

    private static func stix(_ alerts: [SecurityAlert], now: Date) -> Data {
        let indicators: [[String: Any]] = hostAlerts(alerts).map { a, address in
            let type = address.map { $0.isIPv4 ? "ipv4-addr" : "ipv6-addr" } ?? "domain-name"
            return [
                "type": "indicator", "spec_version": "2.1", "id": "indicator--\(uuid(a.id))",
                "created": iso(now), "modified": iso(now), "valid_from": iso(a.occurredAt),
                "name": "\(a.kind.title): \(a.entity)", "description": a.message,
                "pattern": "[\(type):value = '\(a.entity)']", "pattern_type": "stix",
            ]
        }
        let bundle: [String: Any] = ["type": "bundle", "id": "bundle--\(uuid(indicators.compactMap { $0["id"] as? String }.joined()))",
                                     "objects": indicators]
        return (try? JSONSerialization.data(withJSONObject: bundle, options: [.prettyPrinted, .sortedKeys])) ?? Data()
    }

    private static func ecs(_ alerts: [SecurityAlert]) -> Data {
        var out = Data()
        for a in alerts {
            var object: [String: Any] = [
                "@timestamp": iso(a.occurredAt),
                "event": ["kind": "alert", "dataset": "egron.alert", "id": a.id,
                          "severity": a.severity == .critical ? 8 : a.severity == .warning ? 5 : 2],
                "rule": ["name": a.kind.title, "id": a.kind.rawValue],
                "message": a.message,
                "process": ["name": a.appNames.joined(separator: ", ")],
            ]
            if a.kind.entityIsHost {
                if IPAddress(a.entity) != nil { object["destination"] = ["ip": a.entity]; object["related"] = ["ip": [a.entity]] }
                else { object["destination"] = ["domain": a.entity]; object["url"] = ["domain": a.entity] }
            }
            guard let line = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]) else { continue }
            out.append(line)
            out.append(0x0A)
        }
        return out
    }

    private static func yaraL(_ alerts: [SecurityAlert]) -> String {
        func quoted(_ value: String) -> String {
            "\"" + value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                .split(whereSeparator: \.isNewline).joined(separator: " ") + "\""
        }
        return hostAlerts(alerts).map { a, address in
            let name = "egron_\(a.kind.rawValue)_\(a.entity)".map { $0.isASCII && ($0.isLetter || $0.isNumber) ? $0 : "_" }
            return """
            rule \(String(name)) {
              meta:
                author = "Egron"
                description = \(quoted(a.message))
                severity = \(quoted(a.severity.title))
              events:
                $e.metadata.event_type = "NETWORK_CONNECTION"
                $e.target.\(address == nil ? "hostname" : "ip") = \(quoted(a.entity))
              condition:
                $e
            }
            """
        }.joined(separator: "\n\n") + "\n"
    }
}
