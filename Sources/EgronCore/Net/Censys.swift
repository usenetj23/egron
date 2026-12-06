import Foundation

/// What Censys has scanned on a public address: services, owner, location and what it flags. Like Shodan it describes
/// exposure, not intent, so it carries no verdict.
public struct CensysReport: Sendable, Hashable {
    public struct Service: Sendable, Hashable {
        public var port: Int
        public var protocolName: String
        public var transport: String
    }

    public var ip: String
    /// False when Censys has no record of the address (HTTP 404).
    public var found: Bool
    public var services: [Service] = []
    public var asn: Int?
    public var network: String?
    public var asName: String?
    public var country: String?
    public var city: String?
    public var labels: [String] = []
    public var hostnames: [String] = []
    /// Threat names or identifiers Censys attached to a service, at most ten.
    public var threats: [String] = []
    /// Known flaws attached to a service, at most twenty.
    public var vulnerabilities: [String] = []

    public init(ip: String, found: Bool) { self.ip = ip; self.found = found }

    public var pageURL: URL? { URL(string: "https://platform.censys.io/hosts/\(ip)") }

    public var summary: String {
        guard found else { return "Censys has no record of \(ip)." }
        var lines = ["Censys, \(ip):"]
        if !services.isEmpty {
            lines.append("Services seen: " + services.map { "\($0.port) \($0.protocolName)" }.joined(separator: ", "))
        }
        if let asName { lines.append("Network: \(asName)" + (asn.map { ", AS\($0)" } ?? "")) }
        if let country { lines.append("Location: " + [city, country].compactMap { $0 }.joined(separator: ", ")) }
        if !hostnames.isEmpty { lines.append("Host names: \(hostnames.joined(separator: ", "))") }
        if !labels.isEmpty { lines.append("Labels: \(labels.joined(separator: ", "))") }
        if !threats.isEmpty { lines.append("Threats: \(threats.joined(separator: ", "))") }
        if !vulnerabilities.isEmpty { lines.append("Known vulnerabilities: \(vulnerabilities.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }
}

extension ThreatIntelFetcher {
    /// `GET /v3/global/asset/host/{ip}` on the Censys Platform, with a personal access token as a bearer.
    /// A lookup costs credits on the account. Only a public address is sent, on a click.
    public func censys(ip: String, token: String, organizationID: String = "") async throws -> CensysReport {
        guard !token.isEmpty else { throw VirusTotalFailure(message: "No Censys access token configured") }
        guard Self.isShareable(ip) else { throw VirusTotalFailure(message: "Local addresses are never sent to a provider") }
        var components = URLComponents(string: "https://api.platform.censys.io/v3/global/asset/host/\(ip)")
        let organization = organizationID.trimmingCharacters(in: .whitespaces)
        if !organization.isEmpty { components?.queryItems = [URLQueryItem(name: "organization_id", value: organization)] }
        guard let url = components?.url else { throw VirusTotalFailure(message: "Not a valid address") }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request)
            if (response as? HTTPURLResponse)?.statusCode == 404 { return CensysReport(ip: ip, found: false) }
            try Self.ok(response, data: data)
            guard let report = Self.censysReport(data, ip: ip) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: error.message)
        }
    }

    static func censysReport(_ data: Data, ip: String) -> CensysReport? {
        guard data.count <= 4_000_000, let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let result = root["result"] as? [String: Any] else { return nil }
        // The Platform wraps the host in "resource"; older answers put it straight under "result".
        let host = (result["resource"] as? [String: Any]) ?? result
        guard host["ip"] != nil || host["services"] != nil else { return nil }
        var report = CensysReport(ip: ip, found: true)
        var threats: [String] = [], vulns = Set<String>()
        for service in ((host["services"] as? [[String: Any]]) ?? []).prefix(60) {
            guard let port = service["port"] as? Int else { continue }
            let name = (service["protocol"] as? String) ?? (service["service_name"] as? String) ?? "UNKNOWN"
            report.services.append(.init(port: port, protocolName: String(name.prefix(30)),
                                         transport: String(((service["transport_protocol"] as? String) ?? "").prefix(10))))
            for item in (service["threats"] as? [Any]) ?? [] { if let text = Self.censysName(item), !threats.contains(text) { threats.append(text) } }
            for item in (service["vulns"] as? [Any]) ?? [] { if let text = Self.censysName(item) { vulns.insert(text) } }
        }
        report.services.sort { ($0.port, $0.protocolName) < ($1.port, $1.protocolName) }
        report.threats = Array(threats.prefix(10))
        report.vulnerabilities = Array(vulns.sorted().prefix(20))
        let system = (host["autonomous_system"] as? [String: Any]) ?? (host["routing"] as? [String: Any])
        report.asn = system?["asn"] as? Int
        report.asName = (system?["name"] as? String).map { String($0.prefix(80)) }
        report.network = system?["bgp_prefix"] as? String
        let location = host["location"] as? [String: Any]
        report.country = location?["country"] as? String
        report.city = location?["city"] as? String
        report.labels = ((host["labels"] as? [Any]) ?? []).compactMap(Self.censysName).prefix(10).map { $0 }
        if let dns = host["dns"] as? [String: Any], let names = (dns["names"] as? [String]) ?? (dns["reverse_dns"] as? [String: Any])?["names"] as? [String] {
            report.hostnames = names.prefix(8).map { String($0.prefix(100)) }
        }
        return report
    }

    /// A label, threat or flaw as text: a plain string, or the name or id of an object.
    private static func censysName(_ item: Any) -> String? {
        if let text = item as? String { return String(text.prefix(80)) }
        guard let object = item as? [String: Any] else { return nil }
        for key in ["name", "id", "cve_id"] { if let text = object[key] as? String { return String(text.prefix(80)) } }
        return nil
    }
}
