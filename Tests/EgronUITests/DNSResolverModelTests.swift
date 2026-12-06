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

extension DNSResolverModelTests {
    private final class Sent: @unchecked Sendable { var values: [DNSProxySettings?] = [] }

    @Test func handsTheFilterTheSettingsAndStandsDownWhenItTakesOver() {
        let m = AppModel.preview
        m.dnsResolverPort = 0
        let sent = Sent()
        m.onDNSProxyChanged = { sent.values.append($0) }

        m.updateSettings {
            $0.dnsProtectionEnabled = true
            $0.dnsUpstreamURL = ""
            $0.dnsOverrides = ["10.0.0.5 nas.example"]
            $0.dnsSinkholeAddress = "10.0.0.9"
        }
        #expect(sent.values.last == DNSProxySettings(overrides: ["10.0.0.5 nas.example"], sinkholeAddress: "10.0.0.9"))
        #expect(m.lastError == nil, "the filter extension needs no upstream of its own")
        #expect(!m.dnsResolverRunning)

        m.setDNSProxyState(.active)
        #expect(m.dnsProxyState == .active)
        m.updateSettings { $0.dnsUpstreamURL = "192.0.2.1" }
        #expect(!m.dnsResolverRunning, "no loopback listener while the filter answers DNS")

        m.updateSettings { $0.dnsProtectionEnabled = false }
        #expect(sent.values.last == .some(nil))
    }
}
