import Foundation
import Testing
import Darwin
@testable import EgronCore

// MARK: hand-built wire packets
//
// Queries are assembled byte by byte, the same way DNSFirewallTests does it: the
// resolver must read what real resolvers put on the wire and refuse what attackers
// put on it (short datagrams, self-referencing compression pointers, oversize).

private func wireName(_ name: String) -> [UInt8] {
    var out: [UInt8] = []
    for label in name.split(separator: ".", omittingEmptySubsequences: false) {
        let raw = [UInt8](label.utf8)
        out.append(UInt8(raw.count))
        out.append(contentsOf: raw)
    }
    out.append(0)
    return out
}

private func be16(_ value: Int) -> [UInt8] { [UInt8((value >> 8) & 0xff), UInt8(value & 0xff)] }

private func queryBytes(name: String, id: UInt16 = 0x4a3f, qtype: Int = 1, qclass: Int = 1) -> [UInt8] {
    var out: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00]
    out += be16(1) + be16(0) + be16(0) + be16(0)
    out.append(contentsOf: wireName(name))
    out += be16(qtype) + be16(qclass)
    return out
}

// MARK: fakes

/// Records every call and answers (or fails) per the script set for each upstream.
/// The resolver's failover order and verbatim relay are asserted against this.
private final class ScriptedTransport: DNSQueryTransport, @unchecked Sendable {
    enum Behavior: Sendable {
        case succeed(Data)
        case fail(DNSQueryTransportError)
    }

    private let lock = NSLock()
    private var behaviors: [DNSUpstream: Behavior] = [:]
    private var recordedCalls: [DNSUpstream] = []
    private var recordedQueries: [Data] = []

    var calls: [DNSUpstream] { lock.lock(); defer { lock.unlock() }; return recordedCalls }
    var queries: [Data] { lock.lock(); defer { lock.unlock() }; return recordedQueries }

    func script(_ upstream: DNSUpstream, _ behavior: Behavior) {
        lock.lock()
        behaviors[upstream] = behavior
        lock.unlock()
    }

    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        let behavior = record(query, to: upstream)
        switch behavior {
        case .succeed(let data): return data
        case .fail(let error): throw error
        }
    }

    /// Synchronous shim: NSLock is unavailable from async contexts on this SDK,
    /// and the bookkeeping is trivial, so it lives outside the async body.
    private func record(_ query: Data, to upstream: DNSUpstream) -> Behavior {
        lock.lock()
        defer { lock.unlock() }
        recordedCalls.append(upstream)
        recordedQueries.append(query)
        return behaviors[upstream] ?? .fail(.invalidUpstream)
    }
}

/// Blocks inside send() until release() is called. Used to saturate the
/// in-flight cap deterministically and to prove blocked queries never forward.
private final class HangingTransport: DNSQueryTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var entered = 0
    private var released = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    var enteredCount: Int { lock.lock(); defer { lock.unlock() }; return entered }

    func release() {
        lock.lock()
        released = true
        let toResume = waiters
        waiters = []
        lock.unlock()
        for waiter in toResume { waiter.resume() }
    }

    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        if enter() { return Data([0xEE]) }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            self.lock.lock()
            if self.released {
                self.lock.unlock()
                continuation.resume()
            } else {
                self.waiters.append(continuation)
                self.lock.unlock()
            }
        }
        return Data([0xEE])
    }

    /// Synchronous shim (NSLock is unavailable from async contexts): records that
    /// send() was entered and reports whether release() already happened.
    private func enter() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        entered += 1
        return released
    }
}

// MARK: DoH stub (URLProtocol)

private final class RequestLog: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [(method: String, url: String)] = []

    var all: [(method: String, url: String)] { lock.lock(); defer { lock.unlock() }; return entries }

    func record(_ request: URLRequest) {
        lock.lock()
        entries.append((request.httpMethod ?? "?", request.url?.absoluteString ?? "?"))
        lock.unlock()
    }
}

/// Answers per-host with whatever the test registered. Keyed by host so parallel
/// tests cannot stomp on each other's stubs.
private final class DoHResponderTable: @unchecked Sendable {
    static let shared = DoHResponderTable()

    private let lock = NSLock()
    private var responders: [String: @Sendable (URLRequest) -> (Int, Data)] = [:]

    func register(host: String, _ responder: @escaping @Sendable (URLRequest) -> (Int, Data)) {
        lock.lock()
        responders[host] = responder
        lock.unlock()
    }

    func unregister(host: String) {
        lock.lock()
        responders[host] = nil
        lock.unlock()
    }

    func lookup(host: String) -> (@Sendable (URLRequest) -> (Int, Data))? {
        lock.lock()
        defer { lock.unlock() }
        return responders[host]
    }
}

private final class DoHStubProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let host = url.host,
              let responder = DoHResponderTable.shared.lookup(host: host) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        let (status, body) = responder(request)
        guard let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                             headerFields: ["Content-Type": "application/dns-message"]) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

// MARK: helpers

/// `DispatchSemaphore.wait` is marked `@noasync`, so an async test cannot call it
/// directly. This shim runs the blocking wait in a synchronous context, which is
/// exactly what the test wants anyway: park the caller until the server thread is done.
private func blockingWait(_ semaphore: DispatchSemaphore, timeout: DispatchTime) -> DispatchTimeoutResult {
    semaphore.wait(timeout: timeout)
}

private func makeUpstreams() -> (DNSUpstream, DNSUpstream, DNSUpstream) {
    guard let a = DNSUpstream(.plain(host: "192.0.2.53", port: 53)),
          let b = DNSUpstream(.plain(host: "192.0.2.54", port: 53)),
          let c = DNSUpstream(.plain(host: "192.0.2.55", port: 53)) else {
        Issue.record("test upstream literals must construct")
        fatalError("unreachable")
    }
    return (a, b, c)
}

private func makeResolver(policy: DNSFirewallPolicy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"]),
                          transport: any DNSQueryTransport = ScriptedTransport(),
                          profile: String = "default",
                          maxInFlight: Int = DNSResolver.defaultMaxInFlight) -> DNSResolver {
    let (a, b, c) = makeUpstreams()
    guard let set = DNSUpstreamSet([a, b, c]) else {
        Issue.record("test upstream set must construct")
        fatalError("unreachable")
    }
    return DNSResolver(policy: policy, upstreams: set, transport: transport,
                       activeProfile: profile, maxInFlight: maxInFlight)
}

/// Sends one UDP datagram to a loopback port and waits for the reply. Returns nil
/// on any infrastructure failure or timeout, so tests report an Issue instead of
/// trapping the whole suite.
private func sendUDPQueryAndAwaitReply(_ query: Data, to address: String, port: UInt16,
                                       timeoutSeconds: Int = 5) -> Data? {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
    _ = withUnsafePointer(to: &tv) { p in
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, p, socklen_t(MemoryLayout<timeval>.size))
    }
    var dest = sockaddr_in()
    dest.sin_family = sa_family_t(AF_INET)
    dest.sin_port = port.bigEndian
    guard inet_pton(AF_INET, address, &dest.sin_addr) == 1 else { return nil }
    let sent = query.withUnsafeBytes { raw -> Bool in
        withUnsafePointer(to: dest) { d in
            d.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                sendto(fd, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size)) == raw.count
            }
        }
    }
    guard sent else { return nil }
    var buf = [UInt8](repeating: 0, count: 4096)
    let n = buf.withUnsafeMutableBytes { raw -> ssize_t in
        recv(fd, raw.baseAddress, raw.count, 0)
    }
    guard n > 0 else { return nil }
    return Data(buf[0..<Int(n)])
}

// MARK: tests

@Suite("DNSResolver")
struct DNSResolverTests {

    // MARK: policy decisions

    @Test func blockedQueryIsAnsweredLocallyWithNXDOMAIN() async throws {
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"])
        let transport = ScriptedTransport()
        let resolver = makeResolver(policy: policy, transport: transport)

        let outcome = await resolver.resolve(Data(queryBytes(name: "www.ads.example", id: 0xBEEF)))
        guard let response = outcome.response else {
            Issue.record("a blocked query must get a local answer")
            return
        }
        let packet = try DNSPacket.parse(response)
        #expect(packet.isResponse, "the local answer must be flagged as a response")
        #expect(packet.responseCode == .notExistent, "a blocked name must answer NXDOMAIN")
        #expect(packet.question?.name == "www.ads.example", "the answer must echo the queried name")
        #expect(packet.records.isEmpty, "NXDOMAIN carries no records")
        #expect(packet.id == 0xBEEF, "the answer must echo the query id")
        #expect(transport.calls.isEmpty, "a blocked query must never reach the upstream")
        #expect(outcome.event.outcome == .answeredBlocked(matched: "ads.example"))
        #expect(outcome.event.id == 0xBEEF)
        #expect(outcome.event.name == "www.ads.example")
    }

    @Test func sinkholeBlockActionAnswersWithTheSinkholeAddress() async throws {
        let sinkhole = IPAddress("192.0.2.53")!
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"], blockAction: .sinkhole([sinkhole]))
        let transport = ScriptedTransport()
        let resolver = makeResolver(policy: policy, transport: transport)

        let outcome = await resolver.resolve(Data(queryBytes(name: "track.ads.example")))
        guard let response = outcome.response else {
            Issue.record("a sinkholed query must be answered locally")
            return
        }
        let packet = try DNSPacket.parse(response)
        #expect(packet.isResponse)
        #expect(packet.responseCode == .noError, "a sinkhole answer is NOERROR with a record")
        #expect(packet.records.count == 1, "exactly one A record for a v4 query")
        #expect(packet.records.first?.type == .a)
        #expect(packet.records.first?.address == sinkhole, "the answer must carry the sinkhole address")
        #expect(packet.records.first?.ttl == DNSResponseBuilder.defaultTTL)
        #expect(transport.calls.isEmpty, "a sinkholed query must never reach the upstream")
        #expect(outcome.event.outcome == .answeredBlocked(matched: "ads.example"))
    }

    @Test func sinkholeDeclinesTheWrongAddressFamilyWithNoData() async throws {
        let sinkhole = IPAddress("192.0.2.53")!
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"], blockAction: .sinkhole([sinkhole]))
        let resolver = makeResolver(policy: policy)

        let outcome = await resolver.resolve(Data(queryBytes(name: "track.ads.example", qtype: 28)))
        guard let response = outcome.response else {
            Issue.record("a sinkholed AAAA query must be answered (NODATA), not dropped")
            return
        }
        let packet = try DNSPacket.parse(response)
        #expect(packet.responseCode == .noError)
        #expect(packet.records.isEmpty, "an AAAA query against an A-only sinkhole must be NODATA, not a v4 answer")
    }

    @Test func overriddenNamesAreAnsweredFromTheActiveProfile() async throws {
        let override = IPAddress("192.0.2.10")!
        let policy = DNSFirewallPolicy(overridesByProfile: ["kid": ["youtube.com": [override]]])
        let transport = ScriptedTransport()
        let resolver = makeResolver(policy: policy, transport: transport, profile: "kid")

        let outcome = await resolver.resolve(Data(queryBytes(name: "youtube.com")))
        guard let response = outcome.response else {
            Issue.record("an overridden name must be answered locally")
            return
        }
        let packet = try DNSPacket.parse(response)
        #expect(packet.responseCode == .noError)
        #expect(packet.records.count == 1)
        #expect(packet.records.first?.address == override, "the answer must carry the override address")
        #expect(transport.calls.isEmpty, "an override must never reach the upstream")
        #expect(outcome.event.outcome == .answeredOverride)
    }

    @Test func overrideAnswersAreFamilyFiltered() async throws {
        let v4 = IPAddress("192.0.2.10")!
        let v6 = IPAddress("2001:db8::10")!
        let policy = DNSFirewallPolicy(overridesByProfile: ["kid": ["youtube.com": [v4, v6]]])
        let resolver = makeResolver(policy: policy, profile: "kid")

        let outcome = await resolver.resolve(Data(queryBytes(name: "youtube.com")))
        guard let response = outcome.response else {
            Issue.record("an overridden name must be answered locally")
            return
        }
        let packet = try DNSPacket.parse(response)
        #expect(packet.records.count == 1, "an A query must get only the v4 override")
        #expect(packet.records.first?.address == v4)
    }

    @Test func overridesOnlyApplyToTheirOwnProfile() async {
        let override = IPAddress("192.0.2.10")!
        let policy = DNSFirewallPolicy(overridesByProfile: ["kid": ["youtube.com": [override]]])
        let transport = ScriptedTransport()
        let (primary, _, _) = makeUpstreams()
        transport.script(primary, .succeed(Data([0x01, 0x02])))
        let resolver = makeResolver(policy: policy, transport: transport, profile: "default")

        let query = Data(queryBytes(name: "youtube.com"))
        let forwarded = await resolver.resolve(query)
        #expect(forwarded.event.outcome == .forwarded(upstream: primary),
                "the default profile has no override for youtube.com, so it must forward")
        #expect(transport.calls.count == 1)

        resolver.activeProfile = "kid"
        let overridden = await resolver.resolve(query)
        #expect(overridden.event.outcome == .answeredOverride,
                "switching the active profile must take effect without a restart")
        #expect(transport.calls.count == 1, "the override must be answered locally")
    }

    // MARK: forwarding

    @Test func forwardRelaysUpstreamBytesVerbatim() async {
        let (primary, _, _) = makeUpstreams()
        let arbitrary = Data([0x00, 0x01, 0x02, 0xFF, 0xFE, 0x83]) // not a valid DNS answer; must still relay
        let transport = ScriptedTransport()
        transport.script(primary, .succeed(arbitrary))
        let resolver = makeResolver(transport: transport)

        let query = Data(queryBytes(name: "www.example.com"))
        let outcome = await resolver.resolve(query)
        #expect(outcome.response == arbitrary, "forwarded answers must be relayed byte for byte")
        #expect(transport.queries.first == query, "the original query bytes must be forwarded unchanged")
        #expect(outcome.event.outcome == .forwarded(upstream: primary))
    }

    @Test func forwardFailsOverInOrderAndStopsAtFirstSuccess() async {
        let (a, b, c) = makeUpstreams()
        let canned = Data([0xAA, 0xBB, 0xCC])
        let transport = ScriptedTransport()
        transport.script(a, .fail(.timedOut))
        transport.script(b, .succeed(canned))
        transport.script(c, .succeed(Data([0x99]))) // must never be tried
        let resolver = makeResolver(transport: transport)

        let outcome = await resolver.resolve(Data(queryBytes(name: "www.example.com")))
        #expect(outcome.response == canned, "the first successful upstream's answer must win")
        #expect(transport.calls == [a, b], "failover must walk the set in order and stop at first success")
        #expect(outcome.event.outcome == .forwarded(upstream: b))
    }

    @Test func forwardReportsExhaustionAfterAllUpstreamsFail() async {
        let (a, b, c) = makeUpstreams()
        let transport = ScriptedTransport()
        transport.script(a, .fail(.timedOut))
        transport.script(b, .fail(.receiveFailed("closed")))
        transport.script(c, .fail(.hostResolutionFailed("nope")))
        let resolver = makeResolver(transport: transport)

        let outcome = await resolver.resolve(Data(queryBytes(name: "www.example.com")))
        #expect(outcome.response == nil, "no upstream answered, so the query gets no answer")
        #expect(transport.calls == [a, b, c], "every upstream must be tried exactly once")
        #expect(outcome.event.outcome == .upstreamFailed(attempted: [a, b, c]))
    }

    // MARK: hardening

    @Test func malformedQueriesGetNoAnswer() async {
        let transport = ScriptedTransport()
        let resolver = makeResolver(transport: transport)

        // Truncated header: two bytes is never a DNS message.
        let short = await resolver.resolve(Data([0x12, 0x34]))
        #expect(short.response == nil)
        if case .malformed = short.event.outcome {
            // expected
        } else {
            Issue.record("a 2-byte datagram must be .malformed, got \(short.event.outcome)")
        }

        // A compression pointer that points at itself: the parser must refuse, not loop.
        var loopPacket: [UInt8] = [0x12, 0x34, 0x01, 0x00]
        loopPacket += be16(1) + be16(0) + be16(0) + be16(0)
        loopPacket += [0xC0, 0x0C]        // name at offset 12: pointer to offset 12 (itself)
        loopPacket += be16(1) + be16(1)   // qtype A, qclass IN
        let looped = await resolver.resolve(Data(loopPacket))
        #expect(looped.response == nil)
        if case .malformed = looped.event.outcome {
            // expected
        } else {
            Issue.record("a self-referencing compression pointer must be refused, got \(looped.event.outcome)")
        }

        // Over the 64 KiB cap: refused before parsing.
        let oversized = await resolver.resolve(Data(count: DNSWire.maxMessageBytes + 1))
        #expect(oversized.response == nil)
        #expect(oversized.event.outcome == .oversized(bytes: DNSWire.maxMessageBytes + 1))

        #expect(transport.calls.isEmpty, "malformed input must never reach an upstream")
    }

    @Test func nonQueryDatagramsAreIgnored() async {
        let transport = ScriptedTransport()
        let resolver = makeResolver(transport: transport)

        // QR set: this datagram is a response, not a query. There is no decision to make.
        var responseLike: [UInt8] = [0x12, 0x34, 0x81, 0x80]
        responseLike += be16(1) + be16(0) + be16(0) + be16(0)
        responseLike += wireName("www.example.com") + be16(1) + be16(1)
        let ignored = await resolver.resolve(Data(responseLike))
        #expect(ignored.response == nil)
        #expect(ignored.event.outcome == .ignored)
        #expect(transport.calls.isEmpty, "a response datagram must never be forwarded")
    }

    @Test func inFlightCapRejectsQueriesWhenSaturated() async throws {
        let (primary, _, _) = makeUpstreams()
        let transport = HangingTransport()
        let resolver = makeResolver(transport: transport, maxInFlight: 1)

        let query = Data(queryBytes(name: "www.example.com"))
        let first = Task { await resolver.resolve(query) }

        var waited = 0
        while transport.enteredCount == 0, waited < 500 {
            try await Task.sleep(nanoseconds: 10_000_000)
            waited += 1
        }
        #expect(transport.enteredCount == 1, "the first query must reach the transport and hold the only slot")

        let second = await resolver.resolve(query)
        #expect(second.response == nil)
        #expect(second.event.outcome == .overloaded,
                "a query arriving while the in-flight cap is saturated must be rejected cheaply")

        transport.release()
        let firstOutcome = await first.value
        #expect(firstOutcome.event.outcome == .forwarded(upstream: primary),
                "the held query must still complete once the transport is released")
    }

    // MARK: lifecycle

    @Test func stopIsIdempotentAndRestartWorks() throws {
        let resolver = makeResolver()
        resolver.stop() // stop before start: no-op, must not crash

        let port = try resolver.start(port: 0, address: "127.0.0.1")
        #expect(port != 0, "port 0 must bind an ephemeral port")
        #expect(resolver.boundPort == port)
        #expect(resolver.isRunning)

        resolver.stop()
        resolver.stop() // second stop: no-op; must not deadlock or crash
        #expect(!resolver.isRunning)

        let again = try resolver.start(port: 0, address: "127.0.0.1")
        #expect(again != 0, "restart after stop must work")
        resolver.stop()
    }

    @Test func startWhileRunningThrows() throws {
        let resolver = makeResolver()
        _ = try resolver.start(port: 0, address: "127.0.0.1")
        defer { resolver.stop() }
        #expect(throws: DNSResolverError.self) {
            _ = try resolver.start(port: 0, address: "127.0.0.1")
        }
    }

    @Test func invalidBindAddressThrows() throws {
        let resolver = makeResolver()
        #expect(throws: DNSResolverError.self) {
            _ = try resolver.start(port: 0, address: "not-an-address")
        }
        #expect(!resolver.isRunning)
    }

    // MARK: observability

    @Test func eventStreamObservesDecisions() async {
        let transport = ScriptedTransport()
        let resolver = makeResolver(transport: transport)
        let stream = resolver.makeEventStream()

        let outcome = await resolver.resolve(Data(queryBytes(name: "www.ads.example", id: 0x4A3F)))
        #expect(outcome.response != nil)

        var seen: ResolvedQuery?
        for await event in stream {
            seen = event
            break
        }
        #expect(seen != nil, "the resolver must emit one event per query")
        #expect(seen?.outcome == .answeredBlocked(matched: "ads.example"))
        #expect(seen?.id == 0x4A3F)
        #expect(seen?.name == "www.ads.example")
        #expect(seen?.qtype == .a)
    }

    // MARK: end to end over a real loopback socket

    @Test func listenerAnswersBlockedQueryOnLoopback() throws {
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"])
        let (a, b, c) = makeUpstreams()
        let transport = ScriptedTransport()
        transport.script(a, .fail(.timedOut)) // must never be called
        guard let set = DNSUpstreamSet([a, b, c]) else {
            Issue.record("test upstream set must construct")
            return
        }
        let resolver = DNSResolver(policy: policy, upstreams: set, transport: transport)
        let port = try resolver.start(port: 0, address: "127.0.0.1")
        defer { resolver.stop() }
        #expect(port != 0)

        let query = Data(queryBytes(name: "www.ads.example", id: 0xBEEF))
        guard let response = sendUDPQueryAndAwaitReply(query, to: "127.0.0.1", port: port) else {
            Issue.record("the listener must answer a blocked query on its bound port within 5s")
            return
        }
        let packet = try DNSPacket.parse(response)
        #expect(packet.isResponse, "the listener must answer a query")
        #expect(packet.responseCode == .notExistent, "a blocked name must answer NXDOMAIN over real UDP")
        #expect(packet.question?.name == "www.ads.example")
        #expect(transport.calls.isEmpty, "a blocked query must never reach the upstream")
    }

    // MARK: real transports (loopback only, never the public internet)

    @Test func plainTransportRoundTripsOverLoopbackUDP() async throws {
        // A tiny echo server on an ephemeral loopback port: the plain transport's
        // whole path (address setup, sendto, SO_RCVTIMEO, recvfrom) exercised
        // without touching anything off-machine.
        let serverFD = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard serverFD >= 0 else {
            Issue.record("the test must be able to create a UDP socket")
            return
        }
        var bindAddr = sockaddr_in()
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = 0
        guard inet_pton(AF_INET, "127.0.0.1", &bindAddr.sin_addr) == 1 else {
            Issue.record("loopback address must parse")
            return
        }
        let bound = withUnsafePointer(to: &bindAddr) { p -> Bool in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(serverFD, sa, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        guard bound else {
            Issue.record("the test must be able to bind an ephemeral loopback port")
            close(serverFD)
            return
        }
        var assigned = sockaddr_in()
        var assignedLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &assigned) { p -> Bool in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getsockname(serverFD, sa, &assignedLen) == 0
            }
        }
        guard named else {
            Issue.record("getsockname must report the bound port")
            close(serverFD)
            return
        }
        let port = UInt16(bigEndian: assigned.sin_port)
        #expect(port != 0, "the OS must assign an ephemeral port")

        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            var peer = sockaddr_storage()
            var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            var buf = [UInt8](repeating: 0, count: 4096)
            let n = buf.withUnsafeMutableBytes { raw -> ssize_t in
                withUnsafeMutablePointer(to: &peer) { pptr -> ssize_t in
                    pptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        recvfrom(serverFD, raw.baseAddress, raw.count, 0, sa, &peerLen)
                    }
                }
            }
            if n > 0 {
                _ = buf.withUnsafeBytes { raw -> ssize_t in
                    withUnsafePointer(to: peer) { pptr -> ssize_t in
                        pptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            sendto(serverFD, raw.baseAddress, n, 0, sa, peerLen)
                        }
                    }
                }
            }
            close(serverFD)
            done.signal()
        }

        let query = Data(queryBytes(name: "echo.example"))
        guard let upstream = DNSUpstream(.plain(host: "127.0.0.1", port: port)) else {
            Issue.record("test upstream must construct")
            return
        }
        let transport = NetworkDNSQueryTransport(plainTimeout: 3)
        let echoed = try await transport.send(query, to: upstream)
        #expect(Array(echoed) == Array(query), "the plain transport must relay the datagram unchanged")
        #expect(blockingWait(done, timeout: .now() + 5) == .success, "the echo server must finish")
    }

    @Test func dotToAnUnreachableEndpointFailsHonestly() async {
        // DoT over Network.framework against a closed loopback port. On this
        // platform NWConnection does not fail fast for an unreachable endpoint —
        // it can sit in .setup for seconds — so the transport's timeout is what
        // keeps failover prompt. Any DNSQueryTransportError is an honest failure
        // the resolver can fail over from; a successful "answer" would not be.
        guard let upstream = DNSUpstream(.dot(host: "127.0.0.1", port: 9)) else {
            Issue.record("test upstream must construct")
            return
        }
        let transport = NetworkDNSQueryTransport(dotTimeout: 1)
        let query = Data(queryBytes(name: "example.com"))
        let start = Date()
        do {
            _ = try await transport.send(query, to: upstream)
            Issue.record("DoT to a closed port must not answer")
        } catch is DNSQueryTransportError {
            let elapsed = Date().timeIntervalSince(start)
            #expect(elapsed < 4, "the DoT timeout must bound the wait so failover stays prompt (took \(elapsed)s)")
        } catch {
            Issue.record("DoT failure must surface as DNSQueryTransportError, got \(error)")
        }
    }

    @Test func dohPostSuccessIsUsedDirectly() async throws {
        let query = Data(queryBytes(name: "example.com"))
        let canned = Data([0xAA, 0xBB, 0xCC, 0xDD])
        let log = RequestLog()
        DoHResponderTable.shared.register(host: "doh-direct.test") { request in
            log.record(request)
            return (200, canned)
        }
        defer { DoHResponderTable.shared.unregister(host: "doh-direct.test") }

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [DoHStubProtocol.self]
        let session = URLSession(configuration: config)
        let transport = NetworkDNSQueryTransport(session: session, dohTimeout: 5)
        guard let upstream = DNSUpstream(.doh(url: "https://doh-direct.test/dns-query")) else {
            Issue.record("test upstream must construct")
            return
        }

        let result = try await transport.send(query, to: upstream)
        #expect(result == canned, "a successful DoH POST answer must be returned as-is")
        #expect(log.all.count == 1, "a successful POST must not trigger the GET fallback")
        #expect(log.all.first?.method == "POST")
    }

    @Test func dohFallsBackToGetWhenPostFails() async throws {
        let query = Data(queryBytes(name: "example.com"))
        let canned = Data([0x12, 0x34, 0x81, 0x80])
        let log = RequestLog()
        DoHResponderTable.shared.register(host: "doh-fallback.test") { request in
            log.record(request)
            if request.httpMethod == "POST" { return (500, Data()) } // server refuses POST
            return (200, canned)
        }
        defer { DoHResponderTable.shared.unregister(host: "doh-fallback.test") }

        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [DoHStubProtocol.self]
        let session = URLSession(configuration: config)
        let transport = NetworkDNSQueryTransport(session: session, dohTimeout: 5)
        guard let upstream = DNSUpstream(.doh(url: "https://doh-fallback.test/dns-query")) else {
            Issue.record("test upstream must construct")
            return
        }

        let result = try await transport.send(query, to: upstream)
        #expect(result == canned, "the GET fallback answer must be returned")
        let recorded = log.all
        #expect(recorded.count == 2, "a failed POST must fall back to GET, got \(recorded)")
        #expect(recorded.first?.method == "POST")
        #expect(recorded.last?.method == "GET")
        let expectedParam = "dns=\(NetworkDNSQueryTransport.base64URL(query))"
        #expect(recorded.last?.url.contains(expectedParam) == true,
                "the GET fallback must carry the query as ?dns= base64url: \(recorded.last?.url ?? "")")
    }
}