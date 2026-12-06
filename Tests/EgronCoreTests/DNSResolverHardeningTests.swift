import Foundation
import Testing
import Darwin
@testable import EgronCore

// Hardening of the local DNS resolver: timeouts, failover, question handling and shutdown.

private func rvName(_ name: String) -> [UInt8] {
    var out: [UInt8] = []
    for label in name.split(separator: ".") {
        let raw = [UInt8](label.utf8)
        out.append(UInt8(raw.count)); out.append(contentsOf: raw)
    }
    out.append(0)
    return out
}

private func rvQuery(_ names: [String], id: UInt16 = 0x1234, qtype: UInt8 = 1) -> Data {
    var out: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0x00, UInt8(names.count), 0, 0, 0, 0, 0, 0]
    for name in names { out += rvName(name) + [0, qtype, 0, 1] }
    return Data(out)
}

private final class CountingTransport: DNSQueryTransport, @unchecked Sendable {
    let dead: DNSUpstream
    private let lock = NSLock()
    private var log: [DNSUpstream] = []
    init(dead: DNSUpstream) { self.dead = dead }
    var calls: [DNSUpstream] { lock.lock(); defer { lock.unlock() }; return log }
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        lock.withLock { log.append(upstream) }
        if upstream == dead { throw DNSQueryTransportError.timedOut }
        return Data([0xAA])
    }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Result<Data, Error>?
    func set(_ v: Result<Data, Error>) { lock.lock(); value = v; lock.unlock() }
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value != nil }
}

@Suite("DNS resolver hardening")
struct DNSResolverHardeningTests {

    @Test func fractionalPlainTimeoutStillTimesOut() async throws {
        // A UDP upstream that never answers.
        let (fd, port) = try boundLoopbackUDP()
        let upstream = try #require(DNSUpstream(.plain(host: "127.0.0.1", port: port)))
        let transport = NetworkDNSQueryTransport(plainTimeout: 0.6)

        let flag = Flag()
        Task.detached {
            do { flag.set(.success(try await transport.send(rvQuery(["silent.example"]), to: upstream))) }
            catch { flag.set(.failure(error)) }
        }
        let deadline = Date().addingTimeInterval(4)
        while !flag.isSet && Date() < deadline { try await Task.sleep(for: .milliseconds(50)) }
        #expect(flag.isSet, "a 0.6 s plain timeout must give up within 4 s; it never returned")
        close(fd)
    }

    @Test func failedPrimaryIsSkippedOnLaterQueries() async throws {
        let a = try #require(DNSUpstream(.plain(host: "192.0.2.1", port: 53)))
        let b = try #require(DNSUpstream(.plain(host: "192.0.2.2", port: 53)))
        let set = try #require(DNSUpstreamSet([a, b]))
        let transport = CountingTransport(dead: a)
        let resolver = DNSResolver(policy: DNSFirewallPolicy(), upstreams: set, transport: transport)
        for i in 0..<3 { _ = await resolver.resolve(rvQuery(["q\(i).example.com"])) }
        #expect(transport.calls.filter { $0 == a }.count == 1,
                "a primary that just failed must not be tried again for every query: \(transport.calls)")
    }

    @Test func localAnswerEchoesQuestionCase() async throws {
        let u1 = try #require(DNSUpstream(.plain(host: "192.0.2.1", port: 53)))
        let set = try #require(DNSUpstreamSet([u1]))
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"])
        let resolver = DNSResolver(policy: policy, upstreams: set, transport: CountingTransport(dead: set.upstreams[0]))
        let query = rvQuery(["X.AdS.ExAmple"])
        let outcome = await resolver.resolve(query)
        let response = try #require(outcome.response)
        let qname = rvName("X.AdS.ExAmple")
        #expect(Array(response[12..<(12 + qname.count)]) == qname, "question section must be echoed verbatim")
    }

    @Test func multiQuestionQueriesAreIgnored() async throws {
        let up = try #require(DNSUpstream(.plain(host: "192.0.2.2", port: 53)))
        let set = try #require(DNSUpstreamSet([up]))
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"])
        let deadUp = try #require(DNSUpstream(.plain(host: "192.0.2.9", port: 53)))
        let transport = CountingTransport(dead: deadUp)
        let resolver = DNSResolver(policy: policy, upstreams: set, transport: transport)
        let outcome = await resolver.resolve(rvQuery(["ok.example", "tracker.ads.example"]))
        #expect(transport.calls.isEmpty, "a query naming a blocked domain must not reach the upstream: \(outcome.event.outcome)")
        #expect(outcome.response == nil)
        #expect(outcome.event.outcome == .ignored)
    }

    @Test func dotMessagesAreLengthFramed() throws {
        let query = rvQuery(["example.com"])
        let framed = DNSStreamFraming.frame(query)
        #expect(Array(framed.prefix(2)) == [UInt8(query.count >> 8), UInt8(query.count & 0xff)])
        #expect(framed.dropFirst(2) == query)
        #expect(DNSStreamFraming.length(ofPrefix: Data([0x01, 0x02])) == 258)
        #expect(DNSStreamFraming.length(ofPrefix: Data([0x01])) == nil)
    }

    @Test func stopDoesNotBlockForThePollInterval() throws {
        let u1 = try #require(DNSUpstream(.plain(host: "192.0.2.1", port: 53)))
        let set = try #require(DNSUpstreamSet([u1]))
        var worst: TimeInterval = 0
        for _ in 0..<5 {
            let resolver = DNSResolver(policy: DNSFirewallPolicy(), upstreams: set)
            try resolver.start(port: 0)
            Thread.sleep(forTimeInterval: 0.05)
            let t0 = Date()
            resolver.stop()
            worst = max(worst, Date().timeIntervalSince(t0))
        }
        #expect(worst < 0.05, "stop() blocked for \(worst)s")
    }

    @Test func receiveTimeoutIsNeverNegativeOrZero() {
        let tv = NetworkDNSQueryTransport.receiveTimeout(seconds: 2.6)
        #expect(tv.tv_sec == 2 && tv.tv_usec > 590_000 && tv.tv_usec < 610_000)
        let zero = NetworkDNSQueryTransport.receiveTimeout(seconds: 0)
        #expect(zero.tv_sec == 0 && zero.tv_usec == 1)
        let negative = NetworkDNSQueryTransport.receiveTimeout(seconds: -3)
        #expect(negative.tv_sec == 0 && negative.tv_usec == 1)
    }

    @Test func primaryIsProbedAgainAfterTheRetryInterval() async throws {
        let a = try #require(DNSUpstream(.plain(host: "192.0.2.1", port: 53)))
        let b = try #require(DNSUpstream(.plain(host: "192.0.2.2", port: 53)))
        let set = try #require(DNSUpstreamSet([a, b]))
        let transport = CountingTransport(dead: a)
        let resolver = DNSResolver(policy: DNSFirewallPolicy(), upstreams: set, transport: transport, primaryRetryInterval: 0)
        for i in 0..<3 { _ = await resolver.resolve(rvQuery(["q\(i).example.com"])) }
        #expect(transport.calls == [a, b, a, b, a, b])
    }

    @Test func plainTransportSkipsRepliesWithAnotherID() async throws {
        let (fd, port) = try boundLoopbackUDP()
        defer { close(fd) }
        let query = rvQuery(["echo.example"], id: 0x1234)
        Thread.detachNewThread {
            var peer = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            var buf = [UInt8](repeating: 0, count: 512)
            let n = buf.withUnsafeMutableBytes { raw in
                withUnsafeMutablePointer(to: &peer) { p in
                    p.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, raw.baseAddress, raw.count, 0, $0, &peerLen) }
                }
            }
            guard n > 0 else { return }
            var wrong = Array(buf[0..<n]); wrong[0] = 0x99
            for reply in [wrong, Array(buf[0..<n])] {
                _ = reply.withUnsafeBytes { raw in
                    withUnsafePointer(to: peer) { p in
                        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, raw.baseAddress, raw.count, 0, $0, peerLen) }
                    }
                }
            }
        }
        let upstream = try #require(DNSUpstream(.plain(host: "127.0.0.1", port: port)))
        let reply = try await NetworkDNSQueryTransport(plainTimeout: 3).send(query, to: upstream)
        #expect(reply == query, "the reply with the matching id must be returned, the other one skipped")
    }

    @Test func restartRebindsTheSamePortImmediately() throws {
        let u1 = try #require(DNSUpstream(.plain(host: "192.0.2.1", port: 53)))
        let set = try #require(DNSUpstreamSet([u1]))
        let first = DNSResolver(policy: DNSFirewallPolicy(), upstreams: set)
        let port = try first.start(port: 0)
        first.stop()
        let second = DNSResolver(policy: DNSFirewallPolicy(), upstreams: set)
        #expect(try second.start(port: port) == port)
        second.stop()
    }
}

/// A UDP socket bound to an ephemeral loopback port, and that port.
private func boundLoopbackUDP() throws -> (Int32, UInt16) {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    try #require(fd >= 0)
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    _ = inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)
    let bound = withUnsafePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    try #require(bound == 0)
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    _ = withUnsafeMutablePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    return (fd, UInt16(bigEndian: addr.sin_port))
}
