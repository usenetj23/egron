import Foundation

/// What Shodan knows about a public address: what it exposes to the internet, who runs it and which known flaws its
/// services show. It says nothing about intent, so it carries no verdict.
public struct ShodanReport: Sendable, Hashable {
    public var ip: String
    /// False when Shodan has nothing on the address (HTTP 404).
    public var found: Bool
    public var ports: [Int] = []
    public var organization: String?
    public var isp: String?
    public var asn: String?
    public var country: String?
    public var city: String?
    public var hostnames: [String] = []
    public var tags: [String] = []
    /// CVE identifiers, at most twenty.
    public var vulnerabilities: [String] = []
    /// Product names from the banners, e.g. "nginx 1.18".
    public var products: [String] = []
    public var lastUpdate: String?

    public init(ip: String, found: Bool) { self.ip = ip; self.found = found }

    public var pageURL: URL? { URL(string: "https://www.shodan.io/host/\(ip)") }

    /// One fact per line, for a person or a model.
    public var summary: String {
        guard found else { return "Shodan has no record of \(ip)." }
        var lines = ["Shodan, \(ip):"]
        if !ports.isEmpty { lines.append("Open ports seen: \(ports.map(String.init).joined(separator: ", "))") }
        if let organization { lines.append("Organization: \(organization)") }
        if let isp, isp != organization { lines.append("ISP: \(isp)") }
        if let asn { lines.append("ASN: \(asn)") }
        if !hostnames.isEmpty { lines.append("Host names: \(hostnames.joined(separator: ", "))") }
        if !products.isEmpty { lines.append("Software: \(products.joined(separator: ", "))") }
        if !tags.isEmpty { lines.append("Tags: \(tags.joined(separator: ", "))") }
        if !vulnerabilities.isEmpty { lines.append("Known vulnerabilities: \(vulnerabilities.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }
}

extension ThreatIntelFetcher {
    /// `GET /shodan/host/{ip}`. Only a public address is sent, with the key the person entered, on their click.
    public func shodan(ip: String, apiKey: String) async throws -> ShodanReport {
        guard !apiKey.isEmpty else { throw VirusTotalFailure(message: "No Shodan API key configured") }
        guard Self.isShareable(ip) else { throw VirusTotalFailure(message: "Local addresses are never sent to a provider") }
        var components = URLComponents(string: "https://api.shodan.io/shodan/host/\(ip)")
        components?.queryItems = [URLQueryItem(name: "key", value: apiKey)]
        guard let url = components?.url else { throw VirusTotalFailure(message: "Not a valid address") }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request)
            if (response as? HTTPURLResponse)?.statusCode == 404 { return ShodanReport(ip: ip, found: false) }
            try Self.ok(response, data: data)
            guard let report = Self.shodanReport(data, ip: ip) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: error.message)
        }
    }

    static func shodanReport(_ data: Data, ip: String) -> ShodanReport? {
        guard data.count <= 4_000_000, let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              root["ip_str"] != nil || root["ports"] != nil else { return nil }
        var report = ShodanReport(ip: ip, found: true)
        report.ports = ((root["ports"] as? [Int]) ?? []).sorted().prefix(60).map { $0 }
        report.organization = (root["org"] as? String).map { String($0.prefix(80)) }
        report.isp = (root["isp"] as? String).map { String($0.prefix(80)) }
        report.asn = root["asn"] as? String
        report.country = root["country_name"] as? String
        report.city = root["city"] as? String
        report.hostnames = ((root["hostnames"] as? [String]) ?? []).prefix(8).map { String($0.prefix(100)) }
        report.tags = ((root["tags"] as? [String]) ?? []).prefix(10).map { String($0.prefix(40)) }
        report.lastUpdate = root["last_update"] as? String
        var cves = Set<String>()
        if let list = root["vulns"] as? [String] { cves.formUnion(list) }
        var products: [String] = []
        for banner in (root["data"] as? [[String: Any]]) ?? [] {
            if let vulns = banner["vulns"] as? [String: Any] { cves.formUnion(vulns.keys) }
            if let product = banner["product"] as? String {
                let text = [product, banner["version"] as? String].compactMap { $0 }.joined(separator: " ")
                let clean = String(text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(60))
                if !clean.isEmpty, !products.contains(clean) { products.append(clean) }
            }
        }
        report.vulnerabilities = cves.filter { $0.hasPrefix("CVE-") || $0.hasPrefix("!CVE-") }.sorted().prefix(20).map { $0 }
        report.products = Array(products.prefix(10))
        return report
    }
}
