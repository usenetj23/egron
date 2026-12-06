import Foundation

/// Downloads a subscribed blocklist. Only HTTPS is used, also after a redirect; a list larger than
/// `BlocklistParser.maxBytes` is refused while it downloads. Nothing is sent but the request itself (no cookies, no
/// cache) — except the Basic-auth header of a feed that was subscribed with credentials (`FeedAuth`).
public enum BlocklistDownload {
    public static let refreshInterval: TimeInterval = 7 * 86_400
    /// How soon a list whose last download failed is tried again, so a Mac that was offline does not wait a week.
    public static let retryInterval: TimeInterval = 3600

    public enum Failure: Error, Equatable, Sendable, LocalizedError {
        case notHTTPS
        case http(Int)
        case tooLarge
        case tooManyEntries
        case empty(rejectedLines: Int)
        case notText

        public var errorDescription: String? {
            switch self {
            case .notHTTPS: "Egron only downloads lists over HTTPS."
            case .http(let code): "The server answered with status \(code)."
            case .tooLarge: "The list is larger than \(BlocklistParser.maxBytes / 1_048_576) MB."
            case .tooManyEntries: "The list has more than \(BlocklistParser.maxEntries.formatted()) entries."
            case .empty(let rejected):
                rejected > 0 ? "The download has no domains, addresses or ranges Egron can read (\(rejected) lines skipped)."
                             : "The download is empty."
            case .notText: "The download is not a text file."
            }
        }
    }

    /// A public list offered in the "Subscribe to List" sheet, at its maintainers' own address.
    /// `csvColumn`, when set, names the 0-based column the indicator lives in for CSV feeds.
    public struct Offer: Sendable, Hashable, Identifiable {
        public var name: String
        public var summary: String
        public var url: URL
        public var csvColumn: Int?
        public var id: URL { url }
    }

    public static let offers: [Offer] = [
        Offer(name: "HaGeZi Light", summary: "Ads, tracking, metrics and phishing, with very little that sites need. About 80,000 domains.",
              url: URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light.txt")!),
        Offer(name: "HaGeZi Normal", summary: "All-round protection against ads, tracking, metrics, phishing and malware. About 180,000 domains.",
              url: URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi.txt")!),
        Offer(name: "HaGeZi Threat Intelligence Mini", summary: "Malware, phishing, scam and cryptojacking domains seen recently. About 170,000 domains.",
              url: URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini.txt")!),
        Offer(name: "HaGeZi Threat Intelligence Medium", summary: "The abuse.ch and partner threat feeds at the medium tier, refreshed daily. About 364,000 domains.",
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium.txt")!),
        Offer(name: "HaGeZi Fake", summary: "Fake shops, fake streaming sites, subscription traps and other scam domains. About 11,000 domains.",
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/fake.txt")!),
        Offer(name: "HaGeZi DoH/VPN/TOR/Proxy Bypass", summary: "Domains of encrypted-DNS services, VPNs, TOR entry points and proxies; stops workarounds around your DNS, not malware. About 16,000 domains.",
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-vpn-proxy-bypass.txt")!),
        Offer(name: "HaGeZi Spam TLDs", summary: "Entire top-level domains with a bad reputation (.top, .shop and friends). Aggressive: legitimate sites on those TLDs break too. About 450 TLDs.",
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/spam-tlds.txt")!),
        Offer(name: "CERT Polska Domains", summary: "The Polish CERT's feed of domains used in attacks against Polish organisations, updated by CERT Polska. About 127,000 domains.",
              url: URL(string: "https://hole.cert.pl/domains/v2/domains.txt")!),
        Offer(name: "KADhosts", summary: "A community hosts file of ads, trackers and malware domains. About 51,000 hosts.",
              url: URL(string: "https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt")!),
        Offer(name: "Phishing Army", summary: "Phishing domains, refreshed daily. About 146,000 domains.",
              url: URL(string: "https://phishing.army/download/phishing_army_blocklist.txt")!),
        Offer(name: "OISD Small", summary: "Ads, tracking and malware, tuned to break nothing. About 60,000 domains.",
              url: URL(string: "https://small.oisd.nl/domainswild")!),
        Offer(name: "OISD Big", summary: "The full OISD list of ads, tracking, malware and phishing. About 210,000 domains.",
              url: URL(string: "https://big.oisd.nl/domainswild")!),
        Offer(name: "Steven Black Unified Hosts", summary: "Ads and malware hosts merged from several curated sources. About 80,000 hosts.",
              url: URL(string: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts")!),
        Offer(name: "Peter Lowe’s Ad and Tracking Servers", summary: "A small, long-running list of ad and tracking servers. About 3,500 domains.",
              // The Adblock Plus format names whole domains (`||domain^`), so their subdomains are blocked too.
              url: URL(string: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext")!),
        Offer(name: "FeodoTracker C2 IPs", summary: "abuse.ch's list of the IPs behind the Feodo/Emotet botnet's command-and-control servers. Small and high-signal, refreshed several times a day.",
              url: URL(string: "https://feodotracker.abuse.ch/blocklist/?download=ipblocklist")!),
        Offer(name: "AbuseIPDB worst offenders (7 days)", summary: "IPv4 addresses reported to AbuseIPDB within 7 days at ~100% confidence. About 117,000 addresses; short windows keep false positives low.",
              url: URL(string: "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-7d.ipv4")!),
        Offer(name: "AbuseIPDB worst offenders (30 days)", summary: "IPv4 addresses reported to AbuseIPDB within 30 days at ~100% confidence. About 171,000 addresses; the longest window the list authors recommend.",
              url: URL(string: "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-30d.ipv4")!),
        Offer(name: "OpenPhish Phishing URLs", summary: "Full phishing URLs collected by OpenPhish, refreshed continuously. Enforced on their host until HTTPS inspection lands.",
              url: URL(string: "https://openphish.com/feed.txt")!),
        Offer(name: "TweetFeed Phishing (week)", summary: "Phishing domains, URLs and IPs reported on Twitter/X during the last week. CSV feed; the indicator column is read automatically.",
              url: URL(string: "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/week.csv")!, csvColumn: 3),
        Offer(name: "NetAPI Compromised Domains", summary: "Domains confirmed compromised, cross-checked against sinkhole observations. CSV feed; the domain column is read automatically.",
              url: URL(string: "https://netapi.com/api2/?method=compromised&dataset_type=url&format=csv")!, csvColumn: 0),
        Offer(name: "Blocklist.de All Attackers", summary: "IPs reported for attacks, brute force and scanning by the blocklist.de community. Plain IPv4 list.",
              url: URL(string: "https://lists.blocklist.de/lists/all.txt")!),
        Offer(name: "CINS Army BadGuys", summary: "IPv4 addresses with the worst reputation per CINS (Collative Information Network Security). Plain list.",
              url: URL(string: "https://cinsscore.com/list/ci-badguys.txt")!),
        Offer(name: "BlocklistProject Ransomware", summary: "Domains tied to ransomware operations, maintained by BlocklistProject. Plain list.",
              url: URL(string: "https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt")!),
        Offer(name: "BlocklistProject Phishing", summary: "Phishing domains maintained by BlocklistProject. Plain list.",
              url: URL(string: "https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt")!),
        Offer(name: "BlocklistProject Scam", summary: "Scam and fraud domains maintained by BlocklistProject. Plain list.",
              url: URL(string: "https://raw.githubusercontent.com/blocklistproject/Lists/master/scam.txt")!),
        Offer(name: "Malicious Domains FR", summary: "French aggregation of phishing and malware domains seen across many feeds; top-1M sites excluded to keep false positives down, refreshed hourly. First chunk: the most corroborated domains.",
              url: URL(string: "https://raw.githubusercontent.com/romainmarcoux/malicious-domains/main/full-domains-aa.txt")!),
    ]

    /// A list address the user typed: HTTPS with a host, no user name or password in it. A bare host gets `https://`.
    public static func subscriptionURL(_ text: String) -> URL? {
        var raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, !raw.contains(where: \.isWhitespace) else { return nil }
        if !raw.contains("://") { raw = "https://" + raw }
        guard let url = URL(string: raw), url.scheme?.lowercased() == "https", let host = url.host(), !host.isEmpty,
              url.user() == nil, url.password() == nil else { return nil }
        return url
    }

    /// Whether a subscribed list should be downloaded again at `now`.
    public static func isDue(_ list: Blocklist, now: Date) -> Bool {
        guard list.remoteURL != nil else { return false }
        guard let checked = list.checkedAt else { return true }
        // A list's own header may ask for a shorter (or longer) interval than the default; it was clamped when read.
        let interval = list.lastError == nil ? (list.subscriptionInterval ?? refreshInterval) : retryInterval
        return now.timeIntervalSince(checked) >= interval || checked > now
    }

    /// Downloads and parses the list. Throws `Failure` when it cannot be used, so the caller keeps the entries it has.
    /// `auth` carries Basic-auth credentials for feeds that demand them (a Sekoia IOC Collection, for example);
    /// `csvColumn` names the indicator column for CSV feeds (nil for plain-line lists).
    public static func fetch(_ url: URL, auth: FeedAuth? = nil, csvColumn: Int? = nil) async throws -> BlocklistParser.Result {
        guard url.scheme?.lowercased() == "https" else { throw Failure.notHTTPS }
        return try read(await download(url, auth: auth), csvColumn: csvColumn)
    }

    /// The request Egron sends for a list: an Accept header, plus Basic auth only when the feed has credentials.
    static func listRequest(_ url: URL, auth: FeedAuth? = nil) -> URLRequest {
        var request = URLRequest(url: url)
        request.setValue("text/plain, */*;q=0.1", forHTTPHeaderField: "Accept")
        if let auth, !auth.apiKey.isEmpty {
            request.setValue(auth.authorizationHeader, forHTTPHeaderField: "Authorization")
        }
        return request
    }

    /// Parses a downloaded body.
    static func read(_ data: Data, maxEntries: Int = BlocklistParser.maxEntries, csvColumn: Int? = nil) throws -> BlocklistParser.Result {
        if data.prefix(1024).contains(0) { throw Failure.notText }
        let text = String(decoding: data, as: UTF8.self)
        var parsed = BlocklistParser.parse(text, maxEntries: maxEntries, csvColumn: csvColumn)
        parsed.refreshInterval = BlocklistSubscription.refreshInterval(from: text)
        if parsed.isOverLimit { throw Failure.tooManyEntries }
        guard !parsed.entries.isEmpty else { throw Failure.empty(rejectedLines: parsed.rejectedLines) }
        return parsed
    }

    /// A body capped at `limit` bytes, kept apart from the session delegate so the cap can be tested.
    struct Body {
        let limit: Int
        private(set) var data = Data()

        init(limit: Int) { self.limit = limit }

        /// Checks the length the server announces before the body arrives (-1 when it does not say).
        func admit(expectedLength: Int64) throws {
            if expectedLength > Int64(limit) { throw Failure.tooLarge }
        }

        mutating func append(_ chunk: Data) throws {
            guard data.count + chunk.count <= limit else { throw Failure.tooLarge }
            data.append(chunk)
        }
    }

    private static func download(_ url: URL, auth: FeedAuth? = nil) async throws -> Data {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 60
        config.timeoutIntervalForResource = 300
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.urlCache = nil
        let delegate = Collector(limit: BlocklistParser.maxBytes, feedHost: url.host())
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let request = listRequest(url, auth: auth)
        let task = session.dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(continuation)
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    /// Collects the body, stops when it grows past `limit`, and refuses redirects that leave HTTPS.
    private final class Collector: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var body: Body
        private var failure: Error?
        private var continuation: CheckedContinuation<Data, Error>?
        /// The feed's own host. A redirect elsewhere must not carry the feed's credentials along.
        private let feedHost: String?

        init(limit: Int, feedHost: String? = nil) { body = Body(limit: limit); self.feedHost = feedHost }

        func start(_ continuation: CheckedContinuation<Data, Error>) { lock.withLock { self.continuation = continuation } }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            guard request.url?.scheme?.lowercased() == "https" else {
                lock.withLock { failure = Failure.notHTTPS }
                task.cancel()
                return completionHandler(nil)
            }
            var redirected = request
            if request.url?.host() != feedHost {
                redirected.setValue(nil, forHTTPHeaderField: "Authorization")
            }
            completionHandler(redirected)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            var failed: Error? = (200..<300).contains(status) ? nil : Failure.http(status)
            if failed == nil {
                do { try lock.withLock { try body.admit(expectedLength: response.expectedContentLength) } } catch { failed = error }
            }
            if let failed {
                lock.withLock { failure = failed }
                return completionHandler(.cancel)
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            let over = lock.withLock { () -> Bool in
                do { try body.append(chunk); return false } catch { failure = error; return true }
            }
            if over { dataTask.cancel() }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            let (continuation, result) = lock.withLock { () -> (CheckedContinuation<Data, Error>?, Result<Data, Error>) in
                defer { self.continuation = nil }
                if let failure { return (self.continuation, .failure(failure)) }
                if let error { return (self.continuation, .failure(error)) }
                return (self.continuation, .success(body.data))
            }
            continuation?.resume(with: result)
        }
    }
}
