import Foundation

/// What the user set for DNS protection, as the app hands it to the filter extension.
public struct DNSProxySettings: Codable, Sendable, Equatable {
    public var blockedSuffixes: [String]
    /// Hosts file lines: an address followed by one or more names.
    public var overrides: [String]
    /// The address blocked names resolve to; empty answers that they do not exist.
    public var sinkholeAddress: String
    /// One upstream resolver (UDP, DoT or DoH); empty keeps the server each query was meant for.
    public var upstream: String
    /// Record type numbers to refuse. Optional, so settings saved by earlier builds still decode.
    public var blockedTypes: [UInt16]?

    public static let maximumBytes = 33_554_432

    public init(blockedSuffixes: [String] = [], overrides: [String] = [], sinkholeAddress: String = "", upstream: String = "",
                blockedTypes: [UInt16]? = nil) {
        self.blockedTypes = blockedTypes.flatMap { $0.isEmpty ? nil : $0 }
        self.blockedSuffixes = blockedSuffixes; self.overrides = overrides
        self.sinkholeAddress = sinkholeAddress; self.upstream = upstream
    }

    public init?(data: Data) {
        guard data.count <= Self.maximumBytes, let value = try? JSONDecoder().decode(Self.self, from: data) else { return nil }
        self = value
    }

    public func encoded() -> Data? { try? JSONEncoder().encode(self) }

    public var policy: DNSFirewallPolicy {
        var table: [String: [IPAddress]] = [:]
        for line in overrides {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count > 1, let address = IPAddress(fields[0]) else { continue }
            for name in fields.dropFirst() { table[DomainName.normalize(name), default: []].append(address) }
        }
        let sinkhole = IPAddress(sinkholeAddress.trimmingCharacters(in: .whitespaces))
        return DNSFirewallPolicy(blockedSuffixes: blockedSuffixes, blockAction: sinkhole.map { .sinkhole([$0]) } ?? .nxdomain,
                                 overridesByProfile: ["default": table], blockedTypes: Set(blockedTypes ?? []))
    }

    public var upstreams: DNSUpstreamSet? { DNSUpstreamSet.parse(upstream).set }
}

/// Answers the DNS queries the system hands to Egron's DNS proxy: blocked and overridden names locally, everything
/// else from the configured upstream, or from the server the query was meant for.
public final class DNSProxyEngine: @unchecked Sendable {
    /// Every app's lookups pass through here, so far more may be in flight than for the loopback listener.
    private static let maxInFlight = 512
    private static let maxPassthroughResolvers = 32

    private let transport: any DNSQueryTransport
    private let lock = NSLock()
    private var policy = DNSFirewallPolicy()
    private var configured: DNSResolver?
    private var upstreamHosts: Set<String> = []
    /// One resolver per original server, so failover state and the in-flight bound are per server.
    private var passthrough: [DNSUpstream: DNSResolver] = [:]

    public init(transport: any DNSQueryTransport = NetworkDNSQueryTransport()) {
        self.transport = transport
    }

    public func update(_ settings: DNSProxySettings) {
        let policy = settings.policy
        let upstreams = settings.upstreams
        let resolver = upstreams.map { DNSResolver(policy: policy, upstreams: $0, transport: transport, maxInFlight: Self.maxInFlight) }
        lock.withLock {
            self.policy = policy
            configured = resolver
            upstreamHosts = Set(upstreams?.upstreams.compactMap { $0.host.map(DomainName.normalize) } ?? [])
            passthrough.removeAll()
        }
    }

    /// The reply for one query, or nil when there is none to give (malformed, or the upstream did not answer).
    public func resolve(_ query: Data, originalHost: String, originalPort: UInt16) async -> Data? {
        let name = DNSMessage.query(in: query)?.name
        let resolver: DNSResolver? = lock.withLock {
            if let configured, !(name.map(upstreamHosts.contains) ?? false) { return configured }
            guard let server = DNSUpstream(.plain(host: originalHost, port: originalPort)),
                  let upstreams = DNSUpstreamSet([server]) else { return nil }
            if let known = passthrough[server] { return known }
            if passthrough.count >= Self.maxPassthroughResolvers { passthrough.removeAll() }
            let made = DNSResolver(policy: policy, upstreams: upstreams, transport: transport, maxInFlight: Self.maxInFlight)
            passthrough[server] = made
            return made
        }
        return await resolver?.resolve(query).response
    }
}
