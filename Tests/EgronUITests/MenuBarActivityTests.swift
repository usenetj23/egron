import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("Menu bar activity list") struct MenuBarActivityTests {
    private func traffic(_ name: String, _ bytes: UInt64) -> AppTraffic {
        AppTraffic(app: AppIdentity(name: name, bundleID: "com.example.\(name)", path: "/Applications/\(name).app", signing: .apple),
                   bytesIn: bytes, bytesOut: 0)
    }

    private func names(_ rows: [AppTraffic]) -> [String] { rows.map(\.app.name) }

    @Test func rowsKeepTheirPlaceWhileTheNumbersChange() {
        let first = HeldApps.updated([], with: [traffic("a", 30), traffic("b", 20)], limit: 3)
        let later = HeldApps.updated(first, with: [traffic("b", 900), traffic("c", 500), traffic("a", 40)], limit: 3)
        #expect(names(first) == ["a", "b"])
        #expect(names(later) == ["a", "b", "c"], "newcomers only fill free rows")
        #expect(later.map(\.bytesIn) == [40, 900, 500])
    }

    @Test func aRowStaysWhenItsAppGoesQuiet() {
        let first = HeldApps.updated([], with: [traffic("a", 30), traffic("b", 20)], limit: 2)
        let later = HeldApps.updated(first, with: [traffic("c", 500)], limit: 2)
        #expect(names(later) == ["a", "b"])
        #expect(later.map(\.total) == [0, 0])
    }

    @Test func reopeningRanksAgain() {
        #expect(names(HeldApps.updated([], with: [traffic("c", 500), traffic("a", 40)], limit: 2)) == ["c", "a"])
    }

    @Test func dnsEncryptionIsOffUntilSomethingEncryptedIsRunning() {
        #expect(AppModel.preview.dnsEncryption == .off)
        #expect(DNSEncryption(enabled: true, upstream: "1.1.1.1", resolverRunning: true, proxyActive: false) == .off)
        #expect(DNSEncryption(enabled: true, upstream: "https://cloudflare-dns.com/dns-query", resolverRunning: true, proxyActive: false) == .localOnly)
        #expect(DNSEncryption(enabled: true, upstream: "dns.quad9.net:853", resolverRunning: false, proxyActive: true) == .on)
        #expect(DNSEncryption(enabled: false, upstream: "dns.quad9.net:853", resolverRunning: false, proxyActive: true) == .off)
        #expect(DNSEncryption(enabled: true, upstream: "dns.quad9.net:853\n1.1.1.1", resolverRunning: false, proxyActive: true) == .off)
    }
}
