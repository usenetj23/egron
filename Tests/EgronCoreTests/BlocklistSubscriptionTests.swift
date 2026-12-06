import Foundation
import Testing
@testable import EgronCore

/// Answers requests with canned HTTP responses so the fetcher can be tested offline.
final class ListFetchTestTransport: URLProtocol, @unchecked Sendable {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var replies: [String: (status: Int, body: String)] = [:]

    static func set(_ path: String, _ status: Int, _ body: String = "") { lock.withLock { replies[path] = (status, body) } }
    static func reset() { lock.withLock { replies = [:] } }
    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ListFetchTestTransport.self]
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        let path = request.url?.path ?? ""
        guard let reply = Self.lock.withLock({ Self.replies[path] }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet)); return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

@Suite("Blocklist subscriptions") struct BlocklistSubscriptionTests {
    @Test func normalizesUserInput() {
        #expect(BlocklistSubscription.normalizedURL("hole.cert.pl/domains/v2/domains.txt") == "https://hole.cert.pl/domains/v2/domains.txt")
        #expect(BlocklistSubscription.normalizedURL("  HTTPS://CERT.Pl/Paths.Keep.TXT ") == "https://cert.pl/Paths.Keep.TXT")
        #expect(BlocklistSubscription.normalizedURL("ftp://cert.pl/lists.txt") == nil)
        #expect(BlocklistSubscription.normalizedURL("") == nil)
        #expect(BlocklistSubscription.normalizedURL("not a url") == nil)
    }

    @Test func readsExpiresHintFromTheHeader() {
        #expect(BlocklistSubscription.refreshInterval(from: "# Title: X\n# Expires: 8 hours\ndomain.example") == Double(8 * 3_600))
        #expect(BlocklistSubscription.refreshInterval(from: "# expires: 2 days\ndomain.example") == Double(2 * 86_400))
        #expect(BlocklistSubscription.refreshInterval(from: "# Expires: 5 minutes\ndomain.example") == BlocklistSubscription.minimumRefreshInterval)
        #expect(BlocklistSubscription.refreshInterval(from: "# Expires: 30 days\ndomain.example") == BlocklistSubscription.maximumRefreshInterval)
        #expect(BlocklistSubscription.refreshInterval(from: "# Title: X\ndomain.example") == nil)
        // The hint must sit in the leading comment block.
        #expect(BlocklistSubscription.refreshInterval(from: "domain.example\n# Expires: 8 hours") == nil)
    }

    @Test func suggestedNamePrefersTheTitleHeader() {
        #expect(BlocklistSubscription.suggestedName(url: "https://x.test/tif.txt", text: "# Title: HaGeZi's TIF\n# Expires: 8 hours") == "HaGeZi's TIF")
        #expect(BlocklistSubscription.suggestedName(url: "https://x.test/KADhosts.txt", text: "127.0.0.1 ads.example") == "KADhosts")
    }

    @Test func isDueHonorsTheStoredInterval() {
        let t = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(!BlocklistSubscription.isDue(updatedAt: t, interval: nil, now: t.addingTimeInterval(86_400 - 1)))
        #expect(BlocklistSubscription.isDue(updatedAt: t, interval: nil, now: t.addingTimeInterval(86_400)))
        #expect(BlocklistSubscription.isDue(updatedAt: t, interval: 3_600, now: t.addingTimeInterval(3_601)))
    }

    @Test func presetsNormalizeToHTTPS() {
        for preset in BlocklistSubscription.presets {
            #expect(BlocklistSubscription.normalizedURL(preset.url) == preset.url)
        }
    }

    @Test func fetcherReturnsBodyAndRejectsErrors() async throws {
        ListFetchTestTransport.reset()
        ListFetchTestTransport.set("/domains.txt", 200, "ads.example\n")
        let fetcher = BlocklistFetcher(session: ListFetchTestTransport.session())
        let body = try await fetcher.fetch("https://lists.test/domains.txt")
        #expect(body == "ads.example\n")
        ListFetchTestTransport.set("/gone.txt", 404, "")
        await #expect(throws: (any Error).self) { try await fetcher.fetch("https://lists.test/gone.txt") }
        do {
            _ = try await fetcher.fetch("https://lists.test/gone.txt")
        } catch {
            #expect(error.localizedDescription.contains("404"))
        }
    }
}

@Suite("Blocklist feed authentication") struct BlocklistFeedAuthTests {
    @Test func buildsTheBasicAuthHeader() {
        let auth = FeedAuth(username: "user", apiKey: "secret")
        let expected = "Basic " + Data("user:secret".utf8).base64EncodedString()
        #expect(auth.authorizationHeader == expected)
        #expect(!auth.isEmpty)
        // Sekoia authenticates with any user name and the API key as the password.
        #expect(FeedAuth(username: "", apiKey: "key").authorizationHeader.hasPrefix("Basic "))
        #expect(FeedAuth(username: "", apiKey: "").isEmpty)
    }

    @Test func requestCarriesCredentialsOnlyWhenTheFeedNeedsThem() {
        let url = URL(string: "https://api.sekoia.io/v2/inthreat/collections/abc/objects")!
        let plain = BlocklistDownload.listRequest(url)
        #expect(plain.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(plain.value(forHTTPHeaderField: "Accept")?.contains("text/plain") == true)
        let withAuth = BlocklistDownload.listRequest(url, auth: FeedAuth(username: "user", apiKey: "secret"))
        #expect(withAuth.value(forHTTPHeaderField: "Authorization") == FeedAuth(username: "user", apiKey: "secret").authorizationHeader)
        // An empty key means "no credentials", not a broken Basic header.
        #expect(BlocklistDownload.listRequest(url, auth: FeedAuth(username: "user", apiKey: "")).value(forHTTPHeaderField: "Authorization") == nil)
    }

    @Test func offeredListsArePlainHTTPSAddresses() {
        for offer in BlocklistDownload.offers {
            #expect(offer.url.scheme == "https", "offer \(offer.name) is not HTTPS")
            #expect(offer.url.user() == nil && offer.url.password() == nil, "offer \(offer.name) embeds credentials")
            #expect(BlocklistDownload.subscriptionURL(offer.url.absoluteString) == offer.url)
        }
        // The new providers are all present: HaGeZi specials, CERT Polska, KADhosts, Phishing Army,
        // FeodoTracker C2 and both recommended AbuseIPDB windows.
        let hosts = Set(BlocklistDownload.offers.map(\.url.host))
        for host in ["hole.cert.pl", "cdn.jsdelivr.net", "raw.githubusercontent.com", "phishing.army",
                     "feodotracker.abuse.ch", "small.oisd.nl", "big.oisd.nl"] {
            #expect(hosts.contains(host), "missing offer from \(host)")
        }
    }

    @Test func ipFeedsParseLikeAnyOtherList() {
        // borestad/AbuseIPDB and FeodoTracker serve bare IPv4 addresses, one per line, behind `#` headers.
        let result = BlocklistParser.parse("""
        # Last updated: 2026-12-04 11:34:20 UTC
        185.220.101.1
        45.155.205.233
        185.220.101.1
        """)
        #expect(result.entries.count == 2)
        #expect(result.entries.allSatisfy { $0.kind == .ip })
        #expect(result.duplicates == 1)
        #expect(result.rejectedLines == 0)
    }

    /// The exact source shape builds before the 1.5.0 merge persisted (found in a real user
    /// store): case `subscribed` carrying a String URL, since renamed to `remote` with a URL
    /// payload. The tolerant decoder must read it instead of failing the whole library.
    @Test func legacySubscribedSourceDecodes() throws {
        let legacy = """
        {"id":"08AC7F86-42ED-4429-9D61-313C4383DBCE","name":"domains", \
        "source":{"subscribed":{"url":"https://hole.cert.pl/domains/v2/domains.txt"}}}
        """
        let list = try JSONDecoder().decode(Blocklist.self, from: Data(legacy.utf8))
        guard case .remote(let url) = list.source else {
            Issue.record("Legacy subscribed source should decode as .remote, got \(list.source)")
            return
        }
        #expect(url == URL(string: "https://hole.cert.pl/domains/v2/domains.txt"))
    }

    @Test func sourceEncodesCurrentShapeOnly() throws {
        let url = URL(string: "https://example.com/feed.txt")!
        let data = try JSONEncoder().encode(BlocklistSource.remote(url: url))
        let json = String(decoding: data, as: UTF8.self)
        #expect(json.contains("\"remote\"") && !json.contains("subscribed"))
        #expect(try JSONDecoder().decode(BlocklistSource.self, from: data) == .remote(url: url))
    }
}
