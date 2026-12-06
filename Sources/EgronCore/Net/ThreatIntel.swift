import Foundation

/// Reputation checks against an opt-in provider. Off by default; when the user
/// supplies a key, a host's IP is sent to the chosen provider — nothing else.
/// OpenCTI points at the user's own platform, so nothing leaves their setup.
public enum ThreatIntelProvider: String, CaseIterable, Identifiable, Sendable, Codable {
    case none, abuseipdb, otx, virustotal, opencti

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .none: "Disabled"
        case .abuseipdb: "AbuseIPDB"
        case .otx: "AlienVault OTX"
        case .virustotal: "VirusTotal"
        case .opencti: "OpenCTI"
        }
    }

    /// OpenCTI needs a platform address instead of a vendor key pair; it still takes a token.
    public var needsAPIKey: Bool { self != .none }
    public var needsBaseURL: Bool { self == .opencti }
}

public struct ThreatIntelVerdict: Sendable, Codable, Equatable {
    public enum Status: String, Sendable, Codable { case clean, suspicious, malicious, error }
    /// Why an `.error` verdict failed, so the scheduler can back off the right way.
    public enum Failure: String, Sendable, Codable {
        /// HTTP 429: the provider's quota is spent.
        case rateLimited
        /// HTTP 401/403: the key is wrong; retrying with the same key cannot help.
        case unauthorized
        /// Anything else: network errors, other HTTP statuses, unreadable answers.
        case other
    }

    public var ip: String
    public var provider: ThreatIntelProvider
    public var status: Status
    public var score: Int
    public var detail: String
    public var checkedAt: Date
    /// Set on `.error` verdicts only.
    public var failure: Failure?
    /// What the provider said about the quota with this answer.
    public var rateLimit: ThreatIntelRateLimit?

    public init(ip: String, provider: ThreatIntelProvider, status: Status, score: Int, detail: String,
                checkedAt: Date = Date(), failure: Failure? = nil) {
        self.ip = ip; self.provider = provider; self.status = status; self.score = score; self.detail = detail
        self.checkedAt = checkedAt
        self.failure = failure ?? (status == .error ? .other : nil)
    }

    public var isBad: Bool { status == .malicious || status == .suspicious }
}

/// One HTTP call per IP per provider verdict, with the caller handling caching.
/// `session` is injectable so tests can answer without a network.
public struct ThreatIntelFetcher: Sendable {
    public var timeout: TimeInterval = 8

    private let session: URLSession
    public init(session: URLSession = .shared) { self.session = session }

    public func check(ip: String, provider: ThreatIntelProvider, apiKey: String, baseURL: String = "") async -> ThreatIntelVerdict {
        guard provider != .none, !apiKey.isEmpty || provider == .none else {
            return ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0, detail: "No API key configured")
        }
        // Last line of defence: a local, private or shared-space address never leaves the Mac.
        guard Self.isShareable(ip) else {
            return ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0,
                                      detail: "Local addresses are never sent to a provider")
        }
        do {
            switch provider {
            case .abuseipdb: return try await abuseipdb(ip: ip, key: apiKey)
            case .otx: return try await otx(ip: ip, key: apiKey)
            case .virustotal: return try await virustotal(ip: ip, key: apiKey)
            case .opencti: return try await opencti(ip: ip, token: apiKey, base: baseURL)
            case .none: return ThreatIntelVerdict(ip: ip, provider: .none, status: .error, score: 0, detail: "Threat intelligence is off")
            }
        } catch let error as ProviderError {
            var verdict = ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0,
                                             detail: error.message, failure: error.failure)
            verdict.rateLimit = error.rateLimit
            return verdict
        } catch {
            return ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0, detail: String(error.localizedDescription.prefix(200)))
        }
    }

    /// Whether `ip` may be sent to an outside provider: a parseable address that is not
    /// loopback, private, link-local, unique-local, multicast, broadcast, unspecified
    /// (0.0.0.0/8, ::) or carrier-grade shared space (100.64.0.0/10, used by Tailscale and ISPs).
    public static func isShareable(_ ip: String) -> Bool {
        guard let address = IPAddress(ip), !address.isLocalNetwork else { return false }
        let b = address.bytes
        if address.isIPv4 {
            if b[0] == 0 { return false }
            if b[0] == 100 && (b[1] & 0xc0) == 64 { return false }
            return true
        }
        return b != [UInt8](repeating: 0, count: 16)
    }

    /// A provider failure with its classification and a short user-facing message.
    struct ProviderError: Error {
        let failure: ThreatIntelVerdict.Failure
        let message: String
        var rateLimit: ThreatIntelRateLimit? = nil
    }

    private static func unreadable() -> ProviderError {
        ProviderError(failure: .other, message: "The provider sent an answer Egron could not read")
    }

    // MARK: - Providers

    private func abuseipdb(ip: String, key: String) async throws -> ThreatIntelVerdict {
        var components = URLComponents(string: "https://api.abuseipdb.com/api/v2/check")!
        components.queryItems = [URLQueryItem(name: "ipAddress", value: ip), URLQueryItem(name: "maxAgeInDays", value: "90")]
        let (data, rateLimit) = try await send(components.url!, headers: ["Key": key, "Accept": "application/json"])
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard let d = root?["data"] as? [String: Any], d["abuseConfidenceScore"] != nil else { throw Self.unreadable() }
        let score = Self.intValue(d["abuseConfidenceScore"])
        let status: ThreatIntelVerdict.Status = score >= 50 ? .malicious : score >= 25 ? .suspicious : .clean
        var verdict = ThreatIntelVerdict(ip: ip, provider: .abuseipdb, status: status, score: score,
                                         detail: "confidence \(score)%, \(Self.intValue(d["totalReports"])) reports"
                                            + ["isp", "usageType"].compactMap { (d[$0] as? String).flatMap { $0.isEmpty ? nil : String($0.prefix(60)) } }
                                                .map { ", \($0)" }.joined())
        verdict.rateLimit = rateLimit
        return verdict
    }

    private func otx(ip: String, key: String) async throws -> ThreatIntelVerdict {
        let family = IPAddress(ip)?.isIPv6 == true ? "IPv6" : "IPv4"
        guard let url = URL(string: "https://otx.alienvault.com/api/v1/indicators/\(family)/\(ip)/general") else {
            throw ProviderError(failure: .other, message: "Not a valid address")
        }
        let data = try await get(url, headers: ["X-OTX-API-KEY": key, "Accept": "application/json"])
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard let pulses = root?["pulse_info"] as? [String: Any] else { throw Self.unreadable() }
        let count = Self.intValue(pulses["count"])
        let names = ((pulses["pulses"] as? [[String: Any]]) ?? []).prefix(3).compactMap { $0["name"] as? String }
        let status: ThreatIntelVerdict.Status = count >= 3 ? .malicious : count >= 1 ? .suspicious : .clean
        return ThreatIntelVerdict(ip: ip, provider: .otx, status: status, score: count,
                                  detail: "\(count) pulses" + (names.isEmpty ? "" : ": \(names.joined(separator: ", "))"))
    }

    private func virustotal(ip: String, key: String) async throws -> ThreatIntelVerdict {
        guard let url = URL(string: "https://www.virustotal.com/api/v3/ip_addresses/\(ip)") else {
            throw ProviderError(failure: .other, message: "Not a valid address")
        }
        let data = try await get(url, headers: ["x-apikey": key, "Accept": "application/json"])
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let attributes = (root?["data"] as? [String: Any])?["attributes"] as? [String: Any]
        guard let stats = attributes?["last_analysis_stats"] as? [String: Any] else { throw Self.unreadable() }
        let hits = Self.intValue(stats["malicious"])
        let sus = Self.intValue(stats["suspicious"])
        let status: ThreatIntelVerdict.Status = hits >= 3 ? .malicious : (hits >= 1 || sus >= 2) ? .suspicious : .clean
        return ThreatIntelVerdict(ip: ip, provider: .virustotal, status: status, score: hits,
                                  detail: "\(hits) malicious / \(sus) suspicious")
    }

    /// OpenCTI: indicators whose STIX pattern mentions the IP. The user's own
    /// platform decides what is malicious; Egron only reads the scores.
    private func opencti(ip: String, token: String, base: String) async throws -> ThreatIntelVerdict {
        let trimmedBase = base.trimmingCharacters(in: .whitespacesAndNewlines)
        let withoutSlash = trimmedBase.hasSuffix("/") ? String(trimmedBase.dropLast()) : trimmedBase
        guard let baseURL = URL(string: withoutSlash) else {
            return ThreatIntelVerdict(ip: ip, provider: .opencti, status: .error, score: 0, detail: "OpenCTI address is not a valid URL")
        }
        let query = """
        query($ip: String!) {
          stixCoreObjects(types: ["Indicator"], first: 10,
            filterGroup: { mode: and, filters: [{ key: "pattern", values: [$ip], operator: contains }] }) {
            edges { node { id name x_opencti_score ... on Indicator { pattern } } }
          }
        }
        """
        let body = try JSONSerialization.data(withJSONObject: ["query": query, "variables": ["ip": ip]])
        let url = baseURL.appendingPathComponent("graphql")
        let data = try await post(url, body: body, headers: ["Authorization": "Bearer \(token)", "Content-Type": "application/json"])
        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard let objects = (root?["data"] as? [String: Any])?["stixCoreObjects"] as? [String: Any] else {
            throw Self.unreadable()
        }
        // The server-side filter is a substring match, so 1.2.3.4 also finds 11.2.3.45:
        // keep only indicators whose pattern names this exact address.
        let edges = (objects["edges"] as? [[String: Any]] ?? []).filter { edge in
            guard let pattern = (edge["node"] as? [String: Any])?["pattern"] as? String else { return true }
            return Self.pattern(pattern, mentions: ip)
        }
        let names = edges.prefix(3).compactMap { ($0["node"] as? [String: Any])?["name"] as? String }
        let best = edges.map { Self.intValue(($0["node"] as? [String: Any])?["x_opencti_score"]) }.max() ?? 0
        let status: ThreatIntelVerdict.Status = edges.isEmpty ? .clean : best >= 50 ? .malicious : .suspicious
        return ThreatIntelVerdict(ip: ip, provider: .opencti, status: status, score: best,
                                  detail: "\(edges.count) indicators" + (names.isEmpty ? "" : ": \(names.joined(separator: ", "))"))
    }

    // MARK: - HTTP

    private func get(_ url: URL, headers: [String: String]) async throws -> Data {
        try await send(url, headers: headers).0
    }

    private func send(_ url: URL, headers: [String: String]) async throws -> (Data, ThreatIntelRateLimit?) {
        var request = URLRequest(url: url, timeoutInterval: timeout)
        for (k, v) in headers { request.setValue(v, forHTTPHeaderField: k) }
        let (data, response) = try await session.data(for: request)
        try Self.ok(response, data: data)
        return (data, ThreatIntelRateLimit(response))
    }

    private func post(_ url: URL, body: Data, headers: [String: String]) async throws -> Data {
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.httpBody = body
        for (k, v) in headers { request.setValue(v, forHTTPHeaderField: k) }
        let (data, response) = try await session.data(for: request)
        try Self.ok(response, data: data)
        return data
    }

    private static func ok(_ response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw ProviderError(failure: .other, message: "The provider returned no HTTP status")
        }
        switch http.statusCode {
        case 200..<300: break
        case 401, 403:
            throw ProviderError(failure: .unauthorized, message: "The provider failed: the API key was rejected")
        case 429:
            throw ProviderError(failure: .rateLimited, message: "The provider failed: the request quota is used up",
                                rateLimit: ThreatIntelRateLimit(response))
        default:
            throw ProviderError(failure: .other, message: "The provider failed: HTTP \(http.statusCode)")
        }
        _ = data
    }

    /// True when `ip` occurs in a STIX pattern as a whole address, not as part of a longer one.
    static func pattern(_ pattern: String, mentions ip: String) -> Bool {
        let addressCharacters = CharacterSet(charactersIn: "0123456789abcdefABCDEF.:")
        func isBoundary(_ character: Character?) -> Bool {
            guard let scalar = character?.unicodeScalars.first else { return true }
            return !addressCharacters.contains(scalar)
        }
        var searchStart = pattern.startIndex
        while let range = pattern.range(of: ip, options: .caseInsensitive, range: searchStart..<pattern.endIndex) {
            let before = range.lowerBound == pattern.startIndex ? nil : pattern[pattern.index(before: range.lowerBound)]
            let after = range.upperBound == pattern.endIndex ? nil : pattern[range.upperBound]
            // A CIDR suffix (`1.2.3.4/32`) still names the address.
            if isBoundary(before) && (isBoundary(after) || after == "/") { return true }
            searchStart = range.upperBound
        }
        return false
    }

    static func intValue(_ value: Any?) -> Int {
        if let n = value as? Int { return n }
        if let n = value as? NSNumber { return n.intValue }
        if let s = value as? String { return Int(s) ?? 0 }
        return 0
    }
}

/// When an address may be (re)checked. Pure bookkeeping, no I/O:
/// - a successful verdict is fresh for `verdictLifetime` (24 h), then checked again; AbuseIPDB, whose quota is per
///   day, is instead asked once per address and UTC day;
/// - a failed check backs that address off for `failureBackoff` (1 h);
/// - HTTP 429 pauses every check for that provider for `rateLimitPause` (1 h);
/// - HTTP 401/403 stops every check for that provider until the API key changes.
public struct ThreatIntelSchedule: Sendable {
    public static let verdictLifetime: TimeInterval = 24 * 3600
    public static let failureBackoff: TimeInterval = 3600
    public static let rateLimitPause: TimeInterval = 3600

    private var retryAfter: [String: Date] = [:]
    private var pausedUntil: [ThreatIntelProvider: Date] = [:]
    private var rejectedKeys: [ThreatIntelProvider: String] = [:]

    public init() {}

    /// False while the provider is rate-limited or its current key was rejected.
    public func providerAvailable(_ provider: ThreatIntelProvider, apiKey: String, now: Date) -> Bool {
        if let rejected = rejectedKeys[provider], rejected == apiKey { return false }
        if let until = pausedUntil[provider], now < until { return false }
        return true
    }

    /// Whether `ip` is due for a check: the provider is available, the address is not
    /// backing off after a failure, and any verdict held for it has expired.
    public func isDue(ip: String, provider: ThreatIntelProvider, apiKey: String,
                      verdict: ThreatIntelVerdict?, now: Date) -> Bool {
        guard providerAvailable(provider, apiKey: apiKey, now: now) else { return false }
        if let until = retryAfter[ip], now < until { return false }
        if let verdict, verdict.provider == provider, Self.isFresh(verdict, now: now) { return false }
        return true
    }

    public static func isFresh(_ verdict: ThreatIntelVerdict, now: Date) -> Bool {
        verdict.provider == .abuseipdb
            ? ThreatIntelCache.day(verdict.checkedAt) == ThreatIntelCache.day(now)
            : now.timeIntervalSince(verdict.checkedAt) < verdictLifetime
    }

    /// Record the outcome of one check made with `apiKey`.
    public mutating func record(_ verdict: ThreatIntelVerdict, apiKey: String, now: Date) {
        guard verdict.status == .error else {
            retryAfter[verdict.ip] = nil
            return
        }
        retryAfter[verdict.ip] = now.addingTimeInterval(Self.failureBackoff)
        switch verdict.failure {
        case .rateLimited: pausedUntil[verdict.provider] = now.addingTimeInterval(Self.rateLimitPause)
        case .unauthorized: rejectedKeys[verdict.provider] = apiKey
        case .other, nil: break
        }
    }

    /// Drop back-off entries that have run out, so the table stays small.
    public mutating func prune(now: Date) {
        retryAfter = retryAfter.filter { now < $0.value }
        pausedUntil = pausedUntil.filter { now < $0.value }
    }
}

// MARK: - VirusTotal by hand

/// What VirusTotal says about one address, domain or URL, asked for by the person with a click.
public struct VirusTotalReport: Sendable, Hashable {
    public enum Target: Sendable, Hashable {
        case address(String), domain(String), url(String)

        public var text: String {
            switch self { case .address(let t), .domain(let t), .url(let t): t }
        }
        public var kind: String {
            switch self { case .address: "Address"; case .domain: "Domain"; case .url: "URL" }
        }

        /// What the text names, or nil when it is none of the three. An address that is local never qualifies.
        public static func detect(_ input: String) -> Target? {
            let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !text.isEmpty, text.utf8.count <= 2048, !text.contains(where: \.isWhitespace) else { return nil }
            if IPAddress(text) != nil { return ThreatIntelFetcher.isShareable(text) ? .address(text) : nil }
            if text.contains("://") {
                guard let url = URL(string: text), let scheme = url.scheme?.lowercased(), ["http", "https", "ftp"].contains(scheme),
                      url.host?.isEmpty == false else { return nil }
                return .url(text)
            }
            let host = DomainName.normalize(text)
            guard host.contains("."), DomainName.isValid(host), !host.allSatisfy({ $0.isNumber || $0 == "." }) else { return nil }
            return .domain(host)
        }

        /// The path under /api/v3. A URL is named by its base64 text without padding, as the documentation says.
        var path: String {
            switch self {
            case .address(let ip): "ip_addresses/\(ip)"
            case .domain(let name): "domains/\(name)"
            case .url(let text):
                "urls/" + Data(text.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-")
                    .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            }
        }

        /// The same object on the VirusTotal site.
        public var pageURL: URL? {
            switch self {
            case .address(let ip): URL(string: "https://www.virustotal.com/gui/ip-address/\(ip)")
            case .domain(let name): URL(string: "https://www.virustotal.com/gui/domain/\(name)")
            case .url(let text):
                text.addingPercentEncoding(withAllowedCharacters: .alphanumerics).flatMap { URL(string: "https://www.virustotal.com/gui/search/\($0)") }
            }
        }
    }

    public var target: Target
    /// False when VirusTotal has no record of it (HTTP 404), which says nothing about whether it is safe.
    public var found: Bool
    public var malicious = 0
    public var suspicious = 0
    public var harmless = 0
    public var undetected = 0
    public var reputation: Int?
    public var categories: [String] = []
    public var lastAnalysis: Date?
    /// Who runs the network of an address.
    public var owner: String?
    public var asn: Int?
    public var country: String?
    public var network: String?
    public var registrar: String?
    public var created: Date?
    /// Page title and where a URL ends up after redirects.
    public var title: String?
    public var finalURL: String?
    public var tags: [String] = []
    /// Engines that flagged it, as "Engine: result", worst first, at most ten.
    public var flaggedBy: [String] = []
    public var communityHarmless = 0
    public var communityMalicious = 0

    /// What a person or a model needs to judge the result, one fact per line.
    public var summary: String {
        guard found else { return "\(target.kind) \(target.text): VirusTotal has no record of it." }
        var lines = ["\(target.kind): \(target.text)",
                     "VirusTotal engines: \(malicious) malicious, \(suspicious) suspicious, \(harmless) harmless, \(undetected) undetected"]
        if let owner { lines.append("Network owner: \(owner)" + (asn.map { ", AS\($0)" } ?? "")) }
        if let country { lines.append("Country: \(country)") }
        if let registrar { lines.append("Registrar: \(registrar)" + (created.map { ", created \($0.formatted(date: .abbreviated, time: .omitted))" } ?? "")) }
        if let title { lines.append("Page title: \(title)") }
        if let finalURL, finalURL != target.text { lines.append("Ends at: \(finalURL)") }
        if let reputation { lines.append("Community reputation: \(reputation) (\(communityMalicious) malicious votes, \(communityHarmless) harmless)") }
        if !categories.isEmpty { lines.append("Categories: \(categories.joined(separator: ", "))") }
        if !tags.isEmpty { lines.append("Tags: \(tags.joined(separator: ", "))") }
        if !flaggedBy.isEmpty { lines.append("Flagged by: \(flaggedBy.joined(separator: "; "))") }
        return lines.joined(separator: "\n")
    }

    public var status: ThreatIntelVerdict.Status {
        malicious >= 3 ? .malicious : (malicious >= 1 || suspicious >= 2) ? .suspicious : .clean
    }
}

public struct VirusTotalFailure: Error, LocalizedError, Sendable {
    public let message: String
    public init(message: String) { self.message = message }
    public var errorDescription: String? { message }
}

extension ThreatIntelFetcher {
    /// Reads `/api/v3/ip_addresses`, `/domains` or `/urls`. Only what the person chose to check is sent, with their key.
    public func virusTotal(_ target: VirusTotalReport.Target, apiKey: String) async throws -> VirusTotalReport {
        guard !apiKey.isEmpty else { throw VirusTotalFailure(message: "No API key configured") }
        guard let url = URL(string: "https://www.virustotal.com/api/v3/" + target.path) else {
            throw VirusTotalFailure(message: "Not something VirusTotal can look up")
        }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue(apiKey, forHTTPHeaderField: "x-apikey")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request)
            if (response as? HTTPURLResponse)?.statusCode == 404 { return VirusTotalReport(target: target, found: false) }
            try Self.ok(response, data: data)
            guard let report = Self.virusTotalReport(data, target: target) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: error.message)
        }
    }

    static func virusTotalReport(_ data: Data, target: VirusTotalReport.Target) -> VirusTotalReport? {
        guard data.count <= 2_000_000,
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let attributes = (root["data"] as? [String: Any])?["attributes"] as? [String: Any],
              let stats = attributes["last_analysis_stats"] as? [String: Any] else { return nil }
        var report = VirusTotalReport(target: target, found: true)
        report.malicious = intValue(stats["malicious"]); report.suspicious = intValue(stats["suspicious"])
        report.harmless = intValue(stats["harmless"]); report.undetected = intValue(stats["undetected"])
        if let reputation = attributes["reputation"] as? Int { report.reputation = reputation }
        if let categories = attributes["categories"] as? [String: String] { report.categories = Array(Set(categories.values)).sorted() }
        if let seconds = attributes["last_analysis_date"] as? Int { report.lastAnalysis = Date(timeIntervalSince1970: TimeInterval(seconds)) }
        report.owner = attributes["as_owner"] as? String
        report.asn = attributes["asn"] as? Int
        report.country = attributes["country"] as? String
        report.network = attributes["network"] as? String
        report.registrar = attributes["registrar"] as? String
        if let seconds = attributes["creation_date"] as? Int { report.created = Date(timeIntervalSince1970: TimeInterval(seconds)) }
        report.title = (attributes["title"] as? String).map { String($0.prefix(200)) }
        report.finalURL = (attributes["last_final_url"] as? String).map { String($0.prefix(300)) }
        report.tags = ((attributes["tags"] as? [String]) ?? []).prefix(12).map { String($0.prefix(40)) }
        if let votes = attributes["total_votes"] as? [String: Any] {
            report.communityHarmless = intValue(votes["harmless"]); report.communityMalicious = intValue(votes["malicious"])
        }
        if let results = attributes["last_analysis_results"] as? [String: [String: Any]] {
            let flagged = results.compactMap { name, entry -> (Int, String)? in
                let category = entry["category"] as? String
                guard category == "malicious" || category == "suspicious" else { return nil }
                let result = (entry["result"] as? String).map { String($0.prefix(40)) } ?? category ?? ""
                return (category == "malicious" ? 0 : 1, "\(String(name.prefix(40))): \(result)")
            }
            report.flaggedBy = flagged.sorted { ($0.0, $0.1) < ($1.0, $1.1) }.prefix(10).map(\.1)
        }
        return report
    }
}

// MARK: - Several providers

/// One provider with its own key, in the order checks try them.
public struct ThreatIntelAccount: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var provider: ThreatIntelProvider
    public var apiKey: String
    /// Platform address, for OpenCTI.
    public var baseURL: String
    /// Checks per day the account allows, when the provider has such a limit that Egron knows.
    public var dailyLimit: Int?

    /// The account the settings name as the main one.
    public static let primaryID = UUID(uuidString: "00000000-0000-0000-0000-00000000A001")!

    public init(id: UUID = UUID(), provider: ThreatIntelProvider, apiKey: String = "", baseURL: String = "", dailyLimit: Int? = nil) {
        self.id = id; self.provider = provider; self.apiKey = apiKey; self.baseURL = baseURL; self.dailyLimit = dailyLimit
    }

    /// Whether it can be used at all: a provider that is on and has what it needs.
    public var isConfigured: Bool {
        provider != .none && (!provider.needsAPIKey || !apiKey.isEmpty) && (!provider.needsBaseURL || !baseURL.isEmpty)
    }
}
