import Foundation

/// Where the Tranco list of popular sites ranks a domain. A high rank means a well-known site, which is a reason to
/// doubt an alarm about it; a missing rank says nothing either way.
public struct TrancoRank: Sendable, Hashable {
    public struct Day: Sendable, Hashable { public var date: String; public var rank: Int }

    public var domain: String
    /// Newest first. Empty when the domain is on none of the lists of the past 30 days.
    public var days: [Day]

    public init(domain: String, days: [Day]) { self.domain = domain; self.days = days }

    public var isListed: Bool { !days.isEmpty }
    public var latest: Int? { days.first?.rank }
    public var best: Int? { days.map(\.rank).min() }

    public var summary: String {
        guard let latest else { return "Tranco: \(domain) is not among the most popular sites of the past 30 days." }
        return "Tranco: \(domain) ranks \(latest) among popular sites (best \(best ?? latest) in \(days.count) days)."
    }
}

extension ThreatIntelFetcher {
    /// `GET /api/ranks/domain/{domain}`: public, no key, one query a second. Only the domain is sent, on a click.
    public func tranco(domain: String) async throws -> TrancoRank {
        let name = DomainName.normalize(domain)
        guard name.contains("."), DomainName.isValid(name), URL(string: "https://tranco-list.eu/api/ranks/domain/\(name)") != nil else {
            throw VirusTotalFailure(message: "Not a domain Tranco can look up")
        }
        var request = URLRequest(url: URL(string: "https://tranco-list.eu/api/ranks/domain/\(name)")!, timeoutInterval: timeout)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await session.data(for: request)
        if (response as? HTTPURLResponse)?.statusCode == 429 { throw VirusTotalFailure(message: "Tranco allows one query a second, try again") }
        do { try Self.ok(response, data: data) } catch let error as ProviderError { throw VirusTotalFailure(message: error.message) }
        guard let rank = Self.trancoRank(data, domain: name) else { throw VirusTotalFailure(message: "Tranco sent an answer Egron could not read") }
        return rank
    }

    static func trancoRank(_ data: Data, domain: String) -> TrancoRank? {
        guard data.count <= 200_000, let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let list = root["ranks"] as? [[String: Any]] else { return nil }
        let days = list.compactMap { entry -> TrancoRank.Day? in
            guard let date = entry["date"] as? String, let rank = entry["rank"] as? Int, rank > 0 else { return nil }
            return .init(date: String(date.prefix(10)), rank: rank)
        }
        return TrancoRank(domain: domain, days: days.sorted { $0.date > $1.date })
    }
}
