import Foundation
import Testing
@testable import EgronCore

@Suite("Browser sites") struct BrowserSitesTests {
    private func connection(_ app: String, bundle: String, host: String?, count: Int = 1, bytes: UInt64 = 10) -> Connection {
        Connection(app: AppIdentity(name: app, bundleID: bundle, path: "/Applications/\(app).app", signing: CodeSigning(kind: .adHoc)),
                   endpoint: Endpoint(host: host, ip: "192.0.2.1", port: 443, transport: .tcp),
                   bytesSent: bytes, bytesReceived: bytes, connectionCount: count,
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    @Test func addsUpSitesPerBrowserAndLeavesOtherAppsOut() throws {
        let result = BrowserSites.summarize([
            connection("Zen", bundle: "app.zen-browser.zen", host: "www.example.com", count: 2),
            connection("Zen", bundle: "app.zen-browser.zen", host: "static.example.com", count: 3),
            connection("Zen", bundle: "app.zen-browser.zen", host: "other.test.pl", count: 1),
            connection("Zen", bundle: "app.zen-browser.zen", host: nil, count: 4),
            connection("Mail", bundle: "com.apple.mail", host: "imap.example.com"),
        ])
        let zen = try #require(result.first)
        #expect(result.count == 1)
        #expect(zen.sites.map(\.domain) == ["example.com", "test.pl"])
        #expect(zen.sites[0].connections == 5 && zen.sites[0].bytes == 40)
        #expect(zen.unnamedConnections == 4, "an address is not a site")
    }

    @Test(arguments: ["app.zen-browser.zen", "com.kagi.kagimacOS", "io.gitlab.librewolf-community", "net.waterfox.waterfox"])
    func theseAreBrowsers(_ bundle: String) {
        #expect(KnownBrowsers.isBrowser(AppIdentity(name: "x", bundleID: bundle, path: "/x", signing: CodeSigning(kind: .adHoc))))
    }
}
