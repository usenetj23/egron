import Foundation
import Testing
import EgronCore
@testable import EgronUI

@MainActor
@Suite("DNS resolver model") struct DNSResolverModelTests {
    @Test func runningStateFollowsTheResolverNotTheSetting() {
        let m = AppModel.preview
        m.dnsResolverPort = 0
        m.updateSettings { $0.dnsProtectionEnabled = true; $0.dnsUpstreamURL = "" }
        #expect(m.settings.dnsProtectionEnabled)
        #expect(!m.dnsResolverRunning, "no valid upstream, so nothing is listening")
        #expect(m.lastError?.title == AppModel.dnsNotStartedTitle)

        m.updateSettings { $0.dnsUpstreamURL = "192.0.2.1" }
        #expect(m.dnsResolverRunning)
        #expect(m.lastError == nil, "the DNS error is cleared once the resolver runs")

        m.updateSettings { $0.dnsProtectionEnabled = false }
        #expect(!m.dnsResolverRunning)
    }

    @Test func successfulStartKeepsUnrelatedErrors() {
        let m = AppModel.preview
        m.dnsResolverPort = 0
        let unrelated = ModelError(title: "Couldn’t save changes", message: "disk full")
        m.lastError = unrelated
        m.updateSettings { $0.dnsProtectionEnabled = true; $0.dnsUpstreamURL = "192.0.2.1" }
        #expect(m.dnsResolverRunning)
        #expect(m.lastError == unrelated)
        m.updateSettings { $0.dnsProtectionEnabled = false }
    }
}
