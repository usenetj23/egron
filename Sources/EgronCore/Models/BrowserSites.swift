import Foundation

/// The sites each browser talked to, from the server names on recorded connections. These are the servers a page
/// loaded from, including third parties, not the addresses typed into the browser.
public struct BrowserSites: Sendable, Hashable, Identifiable {
    public struct Site: Sendable, Hashable, Identifiable {
        public var domain: String
        public var connections: Int
        public var bytes: UInt64
        public var id: String { domain }
    }

    public var app: AppIdentity
    /// Most connections first.
    public var sites: [Site]
    /// Connections to addresses no name is known for.
    public var unnamedConnections: Int
    public var id: String { app.id }

    public var connections: Int { sites.reduce(unnamedConnections) { $0 + $1.connections } }

    /// Browsers with the most connections first.
    public static func summarize(_ connections: some Sequence<Connection>) -> [BrowserSites] {
        var apps: [String: AppIdentity] = [:]
        var sites: [String: [String: Site]] = [:]
        var unnamed: [String: Int] = [:]
        for c in connections where KnownBrowsers.isBrowser(c.app) {
            apps[c.app.id] = c.app
            guard let host = c.endpoint.host, IPAddress(host) == nil else {
                unnamed[c.app.id, default: 0] += c.connectionCount
                continue
            }
            let domain = DomainName.baseDomain(of: host)
            var site = sites[c.app.id]?[domain] ?? Site(domain: domain, connections: 0, bytes: 0)
            site.connections += c.connectionCount
            site.bytes &+= c.bytesSent &+ c.bytesReceived
            sites[c.app.id, default: [:]][domain] = site
        }
        return apps.values.map { app in
            BrowserSites(app: app,
                         sites: (sites[app.id] ?? [:]).values.sorted { ($1.connections, $0.domain) < ($0.connections, $1.domain) },
                         unnamedConnections: unnamed[app.id] ?? 0)
        }
        .sorted { ($1.connections, $0.app.name) < ($0.connections, $1.app.name) }
    }
}
