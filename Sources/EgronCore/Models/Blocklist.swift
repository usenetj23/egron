import Foundation

public enum BlocklistEntryKind: String, Sendable, Codable, Hashable {
    case host, domain, ip, cidr, url
    public var title: String {
        switch self { case .host: "Host"; case .domain: "Domain + subdomains"; case .ip: "IP"; case .cidr: "CIDR"; case .url: "URL" }
    }
}

/// One line of a blocklist: `host.example`, `*.domain.example` (domain and all subdomains), an IP, a CIDR, or a
/// whole `http(s)://` URL as published by URL feeds (OpenPhish, URLhaus-style lists).
public struct BlocklistEntry: Sendable, Hashable, Codable {
    public let value: String
    public let kind: BlocklistEntryKind

    /// Parses one entry. Returns `nil` for anything that is not a valid host, wildcard domain, IP, CIDR or URL.
    public init?(_ raw: String) {
        let v = raw.trimmingCharacters(in: .whitespaces).lowercased()
        guard !v.isEmpty else { return nil }
        if v.hasPrefix("http://") || v.hasPrefix("https://") || v.hasPrefix("hxxp://") || v.hasPrefix("hxxps://") {
            // Defanged schemes (hxxp) are restored; the URL is stored whole, path included, so an HTTP(S)
            // inspection layer can match on path later. `BlocklistIndex` enforces the host today.
            let cleaned = v.hasPrefix("hxxp") ? v.replacingOccurrences(of: "hxxp", with: "http") : v
            guard let u = URL(string: cleaned), let host = u.host, !host.isEmpty,
                  DomainName.isValid(DomainName.normalize(host)) else { return nil }
            self.value = cleaned; self.kind = .url
            return
        }
        if v.contains("/") {
            guard let c = CIDR(v) else { return nil }
            self.value = c.description; self.kind = c.isSingleAddress ? .ip : .cidr
        } else if let ip = IPAddress(v) {
            self.value = ip.description; self.kind = .ip
        } else if v.hasPrefix("*.") {
            let d = String(v.dropFirst(2))
            guard DomainName.isValid(d), d.contains(".") else { return nil }
            self.value = "*." + DomainName.normalize(d); self.kind = .domain
        } else {
            guard DomainName.isValid(v) else { return nil }
            self.value = DomainName.normalize(v); self.kind = .host
        }
    }

    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let e = BlocklistEntry(s) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Invalid blocklist entry"))
        }
        self = e
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(value)
    }
}

/// Credentials for a blocklist feed that demands authentication. Sekoia IOC Collections, for example,
/// serve over HTTP Basic auth: any user name plus the API key as the password. Stored with the list so
/// scheduled refreshes can authenticate; it never leaves this Mac except in that feed's own requests.
public struct FeedAuth: Sendable, Hashable, Codable {
    public var username: String
    public var apiKey: String = ""
    public init(username: String = "", apiKey: String = "") {
        self.username = username; self.apiKey = apiKey
    }
    /// The `Authorization` header value: Basic auth over `username:apiKey`.
    public var authorizationHeader: String {
        "Basic " + Data("\(username):\(apiKey)".utf8).base64EncodedString()
    }
    /// True when neither half is set, so callers can skip the header entirely.
    public var isEmpty: Bool { username.isEmpty && apiKey.isEmpty }

    private enum CodingKeys: String, CodingKey { case username, apiKey }

    /// Reads `apiKey` when present: lists saved by earlier builds kept it in their JSON, and the app moves it to the
    /// Keychain on load (`FeedCredentialStore`).
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        username = try c.decodeIfPresent(String.self, forKey: .username) ?? ""
        apiKey = try c.decodeIfPresent(String.self, forKey: .apiKey) ?? ""
    }

    /// Writes the user name only. The API key is a secret: it is kept in the Keychain, never in the database or in a
    /// configuration sent to the filter extension.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(username, forKey: .username)
    }
}

/// Where a list came from: a file imported from this Mac, the known trackers built into Egron (`TrackerCatalog`), or
/// an HTTPS address the user subscribed to, which Egron downloads again on its own schedule (`BlocklistDownload`).
public enum BlocklistSource: Sendable, Hashable, Codable {
    case imported(path: String)
    /// `version` is the `TrackerCatalog.version` the entries came from.
    case builtIn(version: Int)
    case remote(url: URL)

    // Custom Codable instead of the synthesized one: builds before the 1.5.0 merge persisted
    // subscriptions as `{"subscribed": {"url": "…"}}`; the case was renamed to `remote` and
    // its payload typed `URL` (same wire shape). A strict decoder rejects the old key and the
    // whole blocklist load failed at startup ("Couldn't save changes"). Read the legacy shape
    // so an existing library survives the upgrade; write only the current shape.
    private enum SourceKey: String, CodingKey { case imported, builtIn, remote, subscribed }
    private enum PayloadKey: String, CodingKey { case url, path, version }

    public init(from decoder: Decoder) throws {
        let outer = try decoder.container(keyedBy: SourceKey.self)
        if outer.contains(.imported) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .imported)
            self = .imported(path: try payload.decode(String.self, forKey: .path))
        } else if outer.contains(.remote) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .remote)
            self = .remote(url: try payload.decode(URL.self, forKey: .url))
        } else if outer.contains(.builtIn) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .builtIn)
            self = .builtIn(version: try payload.decode(Int.self, forKey: .version))
        } else if outer.contains(.subscribed) {
            let payload = try outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .subscribed)
            let raw = try payload.decode(String.self, forKey: .url)
            guard let url = URL(string: raw) else {
                throw DecodingError.dataCorrupted(DecodingError.Context(
                    codingPath: decoder.codingPath, debugDescription: "Unreadable subscribed URL"))
            }
            self = .remote(url: url)
        } else {
            throw DecodingError.dataCorrupted(DecodingError.Context(
                codingPath: decoder.codingPath,
                debugDescription: "Expected one of imported/remote/builtIn/subscribed"))
        }
    }

    public func encode(to encoder: Encoder) throws {
        var outer = encoder.container(keyedBy: SourceKey.self)
        switch self {
        case .imported(let path):
            var payload = outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .imported)
            try payload.encode(path, forKey: .path)
        case .builtIn(let version):
            var payload = outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .builtIn)
            try payload.encode(version, forKey: .version)
        case .remote(let url):
            var payload = outer.nestedContainer(keyedBy: PayloadKey.self, forKey: .remote)
            try payload.encode(url, forKey: .url)
        }
    }
}

public enum BlocklistStatus: String, Sendable, Hashable, Codable {
    case on, off
    public var title: String { self == .on ? "On" : "Off" }
}

/// Whose connections a list blocks. `.browsersOnly` implements the “ads in browsers”
/// level of dedicated firewalls: the same list can block trackers for every app or
/// only for browsers, so a user who wants ads gone from Safari but not from his
/// terminal can have both.
public enum BlocklistScope: String, Sendable, Hashable, Codable, CaseIterable {
    case allApps, browsersOnly

    public var title: String {
        switch self { case .allApps: "Every app"; case .browsersOnly: "Browsers only" }
    }
}

public struct Blocklist: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var summary: String
    public var source: BlocklistSource
    public var isEnabled: Bool
    public var entries: [BlocklistEntry]
    /// Connections this list blocked since local midnight (`AppModel` resets it when the day changes).
    public var blockedToday: Int
    /// When the entries last changed. `BlocklistVersion` keys on it, so it moves only when they do.
    public var updatedAt: Date
    public var sortOrder: Int
    /// A subscribed list: when Egron last downloaded it, whether or not the entries changed.
    public var checkedAt: Date?
    /// A subscribed list: why the last download failed, until one succeeds. The list keeps its last good entries.
    public var lastError: String?
    /// Lines of the last import or download that were not a domain, address or range.
    public var skippedLines: Int?
    /// Subscribed lists: the refresh interval asked for by the list's own header, nil for the default.
    public var subscriptionInterval: TimeInterval?
    /// Whose connections this list blocks. Lists saved before scopes existed are `.allApps`.
    public var scope: BlocklistScope = .allApps
    /// Credentials for feeds that demand them (a Sekoia IOC Collection, for example). Nil for public lists.
    public var feedAuth: FeedAuth?
    /// Column of the feed's CSV value (0-based) for feeds that serve CSV instead of plain lines — TweetFeed's
    /// week.csv keeps the indicator in column 3, NetAPI's export in column 0. Nil for plain-text lists.
    public var feedCsvColumn: Int?

    public init(id: UUID = UUID(), name: String, summary: String = "", source: BlocklistSource, isEnabled: Bool = true,
                entries: [BlocklistEntry] = [], blockedToday: Int = 0, updatedAt: Date = Date(), sortOrder: Int = 0,
                checkedAt: Date? = nil, lastError: String? = nil, skippedLines: Int? = nil,
                subscriptionInterval: TimeInterval? = nil, scope: BlocklistScope = .allApps, feedAuth: FeedAuth? = nil,
                feedCsvColumn: Int? = nil) {
        self.id = id; self.name = name; self.summary = summary; self.source = source; self.isEnabled = isEnabled
        self.entries = entries; self.blockedToday = blockedToday; self.updatedAt = updatedAt; self.sortOrder = sortOrder
        self.checkedAt = checkedAt; self.lastError = lastError; self.skippedLines = skippedLines
        self.subscriptionInterval = subscriptionInterval
        self.scope = scope
        self.feedAuth = feedAuth
        self.feedCsvColumn = feedCsvColumn
    }

    private enum CodingKeys: String, CodingKey {
        case id, name, summary, source, isEnabled, entries, blockedToday, updatedAt, sortOrder
        case checkedAt, lastError, skippedLines, subscriptionInterval, scope, feedAuth, feedCsvColumn
    }

    /// Tolerant decoding: lists saved before these fields existed decode with their defaults.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name),
                  summary: try c.decodeIfPresent(String.self, forKey: .summary) ?? "",
                  source: try c.decode(BlocklistSource.self, forKey: .source),
                  isEnabled: try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true,
                  entries: try c.decodeIfPresent([BlocklistEntry].self, forKey: .entries) ?? [],
                  blockedToday: try c.decodeIfPresent(Int.self, forKey: .blockedToday) ?? 0,
                  updatedAt: try c.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date(),
                  sortOrder: try c.decodeIfPresent(Int.self, forKey: .sortOrder) ?? 0,
                  checkedAt: try c.decodeIfPresent(Date.self, forKey: .checkedAt),
                  lastError: try c.decodeIfPresent(String.self, forKey: .lastError),
                  skippedLines: try c.decodeIfPresent(Int.self, forKey: .skippedLines),
                  subscriptionInterval: try c.decodeIfPresent(TimeInterval.self, forKey: .subscriptionInterval),
                  scope: try c.decodeIfPresent(BlocklistScope.self, forKey: .scope) ?? .allApps,
                  feedAuth: try c.decodeIfPresent(FeedAuth.self, forKey: .feedAuth),
                  feedCsvColumn: try c.decodeIfPresent(Int.self, forKey: .feedCsvColumn))
    }

    public var entryCount: Int { entries.count }

    public var status: BlocklistStatus { isEnabled ? .on : .off }

    public var sourceDescription: String {
        switch source {
        case .imported: "Imported file"
        case .builtIn: "Built into Egron"
        case .remote(let url): url.host() ?? "Subscription"
        }
    }
    public var location: String {
        switch source {
        case .imported(let p): p
        case .builtIn: "Egron"
        case .remote(let url): url.absoluteString
        }
    }
    public var isBuiltIn: Bool { if case .builtIn = source { true } else { false } }
    public var remoteURL: URL? { if case .remote(let url) = source { url } else { nil } }

    public var containedKinds: String {
        var seen: [String] = []
        for e in entries {
            let t: String
            switch e.kind { case .host, .domain: t = "Domains"; case .ip: t = "IPs"; case .cidr: t = "CIDR"; case .url: t = "URLs" }
            if !seen.contains(t) { seen.append(t) }
        }
        return seen.isEmpty ? "Empty" : seen.joined(separator: ", ")
    }
}

/// Fast lookup structure for the entries of all enabled blocklists. Built once per configuration change.
public struct BlocklistIndex: Sendable {
    struct Source: Sendable { var listID: UUID; var entry: String }
    private var hosts: [String: Source] = [:]
    private var domains: [String: Source] = [:]
    private var addresses: [IPAddress: Source] = [:]
    private var ranges: [(CIDR, Source)] = []

    public init(lists: [Blocklist]) {
        for list in lists {
            for e in list.entries {
                let src = Source(listID: list.id, entry: e.value)
                switch e.kind {
                case .host: hosts[e.value] = hosts[e.value] ?? src
                case .domain:
                    let d = String(e.value.dropFirst(2))
                    domains[d] = domains[d] ?? src
                case .ip: if let ip = IPAddress(e.value) { addresses[ip] = addresses[ip] ?? src }
                case .cidr: if let c = CIDR(e.value) { ranges.append((c, src)) }
                case .url:
                    // URL feeds are enforced on their host until an HTTP(S) inspection layer can match on path.
                    // The full URL stays in `Source.entry`, so a hit still reports what the feed published.
                    // A URL on an IP literal names that address: flows to it usually carry no host name at all.
                    if let host = URL(string: e.value)?.host {
                        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
                        if let ip = IPAddress(bare) {
                            addresses[ip] = addresses[ip] ?? src
                        } else {
                            let h = DomainName.normalize(host)
                            hosts[h] = hosts[h] ?? src
                        }
                    }
                }
            }
        }
    }

    public struct Hit: Sendable, Hashable {
        public var listID: UUID
        public var entry: String
        public var specificity: Specificity
    }

    public func match(host: String?, ip: String?) -> Hit? {
        var best: Hit?
        func consider(_ s: Source, _ spec: Specificity) {
            if best == nil || spec > best!.specificity { best = Hit(listID: s.listID, entry: s.entry, specificity: spec) }
        }
        func spec(rank: Int, detail: Int) -> Specificity {
            Specificity(serverRank: rank, serverDetail: detail, portRank: 0, appRank: 0, extras: 0)
        }
        if let host {
            let h = DomainName.normalize(host)
            if let s = hosts[h] { consider(s, spec(rank: 4, detail: 0)) }
            var labels = h.split(separator: ".").map(String.init)
            while labels.count >= 2 {
                let candidate = labels.joined(separator: ".")
                if let s = domains[candidate] { consider(s, spec(rank: 3, detail: labels.count)) }
                labels.removeFirst()
            }
        }
        if let ip, let addr = IPAddress(ip) {
            if let s = addresses[addr] { consider(s, spec(rank: 4, detail: 0)) }
            for (cidr, s) in ranges where cidr.contains(addr) { consider(s, spec(rank: 2, detail: cidr.prefixLength)) }
        }
        return best
    }
}
