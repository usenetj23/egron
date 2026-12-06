import Foundation
import Testing
@testable import EgronCore

/// URL feeds (OpenPhish, TweetFeed, NetAPI, …) publish whole `http(s)://` URLs, often defanged.
/// Entries keep the full URL; `BlocklistIndex` enforces on the host until an HTTP(S) inspection
/// layer can match on path. CSV feeds keep the indicator in a per-list column.
@Suite("URL blocklist entries") struct BlocklistURLTests {
    @Test func parsesFullURLsAndRestoresDefangedSchemes() {
        let e = BlocklistEntry("https://evil.example/phish/login")
        #expect(e?.kind == .url)
        // The path is kept: a future inspection layer matches on it; today the index uses the host.
        #expect(e?.value == "https://evil.example/phish/login")
        // Phishing feeds defang schemes (hxxp); Egron restores them. Entries are lowercased like
        // every other kind, so the stored value is the normalized form.
        #expect(BlocklistEntry("hxxp://bad.example/x")?.value == "http://bad.example/x")
        #expect(BlocklistEntry("HXXPS://Bad.Example/Y")?.value == "https://bad.example/y")
        // A scheme without a usable host is not an entry.
        #expect(BlocklistEntry("https://") == nil)
        #expect(BlocklistEntry("http://") == nil)
        // Plain hosts stay hosts — the URL branch only triggers on a scheme.
        #expect(BlocklistEntry("evil.example")?.kind == .host)
    }

    @Test func indexEnforcesURLFeedsOnTheirHost() {
        let list = Blocklist(name: "Phish", summary: "",
                             source: .remote(url: URL(string: "https://feed.test/list.txt")!),
                             entries: [BlocklistEntry("https://evil.example/phish/login")!,
                                       BlocklistEntry("http://c2.test/beacon")!],
                             updatedAt: Date(), sortOrder: 0)
        let index = BlocklistIndex(lists: [list])
        let hit = index.match(host: "evil.example", ip: nil)
        #expect(hit?.entry == "https://evil.example/phish/login")
        #expect(hit?.listID == list.id)
        #expect(index.match(host: "c2.test", ip: nil) != nil)
        #expect(index.match(host: "innocent.example", ip: nil) == nil)
        // A URL is enforced on its exact host; subdomains belong to wildcard (.domain) entries.
        #expect(index.match(host: "sub.evil.example", ip: nil) == nil)
    }

    @Test func csvFeedsReadTheIndicatorColumn() {
        // TweetFeed week.csv header: timestamp,account,type,domain|url|ip,indicator,tags,tweet_url —
        // the indicator sits in column 3 and rows mix URLs with bare domains.
        let tweet = """
        timestamp,account,type,domain|url|ip,indicator,tags,tweet_url
        2026-11-28 00:01:29,PhishStats,url,https://bjwchyy.com/ALWzhBkH/,,#phishing,https://x.com/1
        2026-11-28 00:02:00,PhishStats,domain,bad-domain.example,,#phishing,https://x.com/2
        """
        let r = BlocklistParser.parse(tweet, csvColumn: 3)
        #expect(r.entries.count == 2)
        #expect(r.entries[0].kind == .url)
        #expect(r.entries[1].kind == .host)
        // The header word carries neither a dot nor a scheme, so it is rejected, not stored.
        #expect(r.rejectedLines == 1)

        // NetAPI: the domain is column 0; later columns hold commas inside quotes.
        let netapi = """
        domain,threat_type,evidence,first_seen,last_seen
        1gogetrichrightnow.com,sinkhole-ns,"ns sc-a.sinkhole.shadowserver.org",2019-12-18,2026-12-03
        """
        let n = BlocklistParser.parse(netapi, csvColumn: 0)
        #expect(n.entries.count == 1)
        #expect(n.entries[0].value == "1gogetrichrightnow.com")
        #expect(n.rejectedLines == 1)
    }

    @Test func downloadReadHonorsTheColumn() throws {
        let csv = Data("domain,threat\n1gogetrichrightnow.com,sinkhole\n".utf8)
        let r = try BlocklistDownload.read(csv, csvColumn: 0)
        #expect(r.entries.count == 1)
        #expect(r.entries[0].kind == .host)
    }

    @Test func feedCsvColumnSurvivesARoundTrip() throws {
        var list = Blocklist(name: "TweetFeed", summary: "",
                             source: .remote(url: URL(string: "https://x.test/week.csv")!),
                             entries: [BlocklistEntry("https://a.example/p")!], updatedAt: Date(), sortOrder: 0)
        list.feedCsvColumn = 3
        let back = try JSONDecoder().decode(Blocklist.self, from: JSONEncoder().encode(list))
        #expect(back.feedCsvColumn == 3)
        #expect(back.entries.first?.value == "https://a.example/p")
        #expect(back.entries.first?.kind == .url)
        // Plain-line lists carry no column; lists saved before the field existed decode with nil.
        #expect(Blocklist(name: "x", summary: "", source: .imported(path: "/tmp/x"), updatedAt: Date()).feedCsvColumn == nil)
    }

    @Test func csvOffersDeclareTheirColumn() {
        let tweet = BlocklistDownload.offers.first { $0.name == "TweetFeed Phishing (week)" }
        #expect(tweet?.csvColumn == 3)
        let netapi = BlocklistDownload.offers.first { $0.name == "NetAPI Compromised Domains" }
        #expect(netapi?.csvColumn == 0)
        // Plain-line offers carry no column.
        #expect(BlocklistDownload.offers.first { $0.name == "OpenPhish Phishing URLs" }?.csvColumn == nil)
        #expect(BlocklistDownload.offers.allSatisfy { $0.csvColumn == nil || ($0.csvColumn ?? -1) >= 0 })
    }
}