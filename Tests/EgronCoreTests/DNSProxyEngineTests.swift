import Foundation
import Testing
@testable import EgronCore

private final class Upstreams: DNSQueryTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [DNSUpstream] = []
    var all: [DNSUpstream] { lock.withLock { asked } }

    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        lock.withLock { asked.append(upstream) }
        return Data("relayed".utf8)
    }
}

private func query(_ name: String) -> Data {
    var bytes: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
    for label in name.split(separator: ".") { bytes.append(UInt8(label.utf8.count)); bytes.append(contentsOf: label.utf8) }
    bytes.append(contentsOf: [0, 0, 1, 0, 1])
    return Data(bytes)
}

@Suite("DNS proxy engine") struct DNSProxyEngineTests {
    private func original() throws -> DNSUpstream { try #require(DNSUpstream(.plain(host: "192.0.2.53", port: 53))) }

    @Test func forwardsToTheServerTheQueryWasMeantForUntilOneIsConfigured() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        let reply = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(reply == Data("relayed".utf8))
        #expect(transport.all == [try original()])
    }

    @Test func usesTheConfiguredUpstream() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(upstream: "198.51.100.1"))
        _ = await engine.resolve(query("example.com"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(transport.all.map(\.host) == ["198.51.100.1"])
    }

    @Test func answersBlockedAndOverriddenNamesItself() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.example"], overrides: ["10.0.0.5 nas.example", "nonsense"],
                                       sinkholeAddress: "10.0.0.9"))
        let blocked = try #require(await engine.resolve(query("x.ads.example"), originalHost: "192.0.2.53", originalPort: 53))
        #expect(DNSMessage.answers(in: blocked)?.addresses == ["10.0.0.9"])
        let overridden = try #require(await engine.resolve(query("nas.example"), originalHost: "192.0.2.53", originalPort: 53))
        #expect(DNSMessage.answers(in: overridden)?.addresses == ["10.0.0.5"])
        #expect(transport.all.isEmpty)
    }

    @Test func withoutASinkholeBlockedNamesDoNotExist() async throws {
        let engine = DNSProxyEngine(transport: Upstreams())
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.example"]))
        let reply = try #require(await engine.resolve(query("ads.example"), originalHost: "192.0.2.53", originalPort: 53))
        #expect(try DNSPacket.parse(reply).responseCode == .notExistent)
    }

    /// Resolving the upstream's own host name goes through the proxy again, so it must not need the upstream.
    @Test func theUpstreamsOwnNameGoesToTheOriginalServer() async throws {
        let transport = Upstreams()
        let engine = DNSProxyEngine(transport: transport)
        engine.update(DNSProxySettings(upstream: "https://doh.example.net/dns-query"))
        _ = await engine.resolve(query("doh.example.net"), originalHost: "192.0.2.53", originalPort: 53)
        #expect(transport.all == [try original()])
    }

    @Test func settingsSurviveEncodingAndAreBounded() throws {
        let settings = DNSProxySettings(blockedSuffixes: ["a.example"], overrides: ["10.0.0.5 b.example"], sinkholeAddress: "::", upstream: "9.9.9.9")
        #expect(DNSProxySettings(data: try #require(settings.encoded())) == settings)
        #expect(DNSProxySettings(data: Data(repeating: 0x20, count: DNSProxySettings.maximumBytes + 1)) == nil)
    }
}

extension DNSProxyEngineTests {
    /// Routers often announce their resolver with a link-local address, which only means something with its interface.
    @Test func forwardsToALinkLocalServerWithItsInterface() async {
        let transport = Upstreams()
        let reply = await DNSProxyEngine(transport: transport).resolve(query("example.com"), originalHost: "fe80::1%en0", originalPort: 53)
        #expect(reply == Data("relayed".utf8))
        #expect(transport.all.map(\.host) == ["fe80::1%en0"])
    }

    @Test func holdsTheLargestBlockedSetTheAppSends() throws {
        let names = (0..<DNSFirewallPolicy.maxBlockedSuffixes).map { "tracker-number-\($0).advertising.example" }
        let data = try #require(DNSProxySettings(blockedSuffixes: names).encoded())
        #expect(DNSProxySettings(data: data) != nil)
    }
}
