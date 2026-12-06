import Foundation

/// What the SANS Internet Storm Center knows about a port: the service registered for it and how much it was probed.
public struct PortIntel: Sendable, Codable, Hashable {
    public var port: UInt16
    /// The day the counts are for, as the Center writes it.
    public var date: String
    /// Probes recorded that day, the addresses probed and the sources that probed.
    public var records: Int
    public var targets: Int
    public var sources: Int
    public var service: String?
    public var serviceName: String?

    public init(port: UInt16, date: String, records: Int, targets: Int, sources: Int, service: String?, serviceName: String?) {
        self.port = port; self.date = date; self.records = records; self.targets = targets; self.sources = sources
        self.service = service; self.serviceName = serviceName
    }
}

/// The Center's port lookup. Only the port number leaves the Mac. Its data is licensed for non-commercial use (CC BY-NC-SA 4.0).
public enum SANSPorts {
    static let maxBytes = 64_000

    public static func url(for port: UInt16) -> URL? { URL(string: "https://isc.sans.edu/api/port/\(port)?json") }

    /// Nil when the reply is not the shape the Center documents.
    public static func parse(_ data: Data, port: UInt16) -> PortIntel? {
        guard data.count <= maxBytes,
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let stats = root["data"] as? [String: Any] else { return nil }
        func count(_ key: String) -> Int { (stats[key] as? Int) ?? 0 }
        let services = root["services"] as? [String: Any]
        // A protocol with no registered service reports 0 or "---".
        func text(_ value: Any?) -> String? {
            guard let s = value as? String, !s.isEmpty, s != "---" else { return nil }
            return s
        }
        let tcp = services?["tcp"] as? [String: Any], udp = services?["udp"] as? [String: Any]
        return PortIntel(port: port, date: (stats["date"] as? String) ?? "", records: count("records"), targets: count("targets"),
                         sources: count("sources"), service: text(tcp?["service"]) ?? text(udp?["service"]),
                         serviceName: text(tcp?["name"]) ?? text(udp?["name"]))
    }

    public static func lookup(_ port: UInt16, session: URLSession = .shared) async throws -> PortIntel {
        guard let url = url(for: port) else { throw URLError(.badURL) }
        var request = URLRequest(url: url, timeoutInterval: 15)
        // A plain client name: the Center asks for contact details, which are the person's to give.
        request.setValue("Egron port lookup", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200, let intel = parse(data, port: port) else { throw URLError(.cannotParseResponse) }
        return intel
    }
}
