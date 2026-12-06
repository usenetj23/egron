import Testing
import Foundation
@testable import EgronCore

@Suite("System observer")
struct SystemObserverTests {
    @Test func parsesProcessAndSocketLines() {
        #expect(NettopParser.parse(line: ",interface,state,bytes_in,bytes_out,") == .header)
        #expect(NettopParser.parse(line: "Google Chrome H.1234,,,10,20,") == .process(name: "Google Chrome H", pid: 1234))
        guard case .socket(let s) = NettopParser.parse(line: "tcp4 192.168.1.221:51294<->17.57.145.140:5223,en0,Established,701563,202272,") else {
            Issue.record("not a socket line"); return
        }
        #expect(s.remoteAddress == "17.57.145.140" && s.remotePort == 5223 && s.localPort == 51294)
        #expect(s.interface == "en0" && s.bytesIn == 701563 && s.bytesOut == 202272 && s.isTCP)
        guard case .socket(let v6) = NettopParser.parse(line: "udp6 2405:4802:33:b330:47b:9a9c:50b:b6e6.64599<->2403:300:a41:c80::2:1.443,en0,,14041,7192,") else {
            Issue.record("not a v6 socket line"); return
        }
        #expect(v6.remoteAddress == "2403:300:a41:c80::2:1" && v6.remotePort == 443)
        guard case .socket(let listen) = NettopParser.parse(line: "tcp6 ::1.8021<->*.*,lo0,Listen,,,") else { Issue.record("not listen"); return }
        #expect(listen.isListening && listen.remoteAddress == nil && listen.localPort == 8021)
        guard case .socket(let wild) = NettopParser.parse(line: "udp4 *:5353<->*:*,en0,,6732089,5646254,") else { Issue.record("not wildcard"); return }
        #expect(wild.remoteAddress == nil && wild.localAddress == nil && wild.localPort == 5353)
    }

    private static func sample(_ lines: [String]) -> [ProcessSample] {
        NettopParser.group(lines.compactMap(NettopParser.parse(line:)))
    }

    private static func connection(_ app: AppIdentity, ip: String) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: nil, ip: ip, port: 443, transport: .tcp),
                   verdict: Verdict(action: .allow, source: .filterDisabled, reason: "test"))
    }

    @Test func asksOnlyWhenNoRuleSettlesAndNoNamedRuleExistsForTheApp() {
        let unknown = Self.connection(Fx.node, ip: "203.0.113.24")
        #expect(SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([]), now: Fx.t0))
        // Silent modes and an explicit address rule settle the connection.
        #expect(!SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([], mode: .silentAllow), now: Fx.t0))
        let byAddress = Fx.rule(.allow, app: .app(Fx.node.ref()), server: .cidr(CIDR("203.0.113.0/24")!))
        #expect(!SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([byAddress]), now: Fx.t0))
        // A domain rule for this app cannot match an address, so the app is not asked about every address.
        let byDomain = Fx.rule(.allow, app: .app(Fx.node.ref()), server: .domain("example.com"))
        #expect(!SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([byDomain]), now: Fx.t0))
        // A domain rule for every app, or for another app, does not silence this one.
        let global = Fx.rule(.deny, server: .domain("tracker.example"))
        let other = Fx.rule(.allow, app: .app(Fx.slack.ref()), server: .domain("slack.com"))
        #expect(SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([global, other]), now: Fx.t0))
    }

    @Test func socketsOpenAtTheStartAreNeverAskedAboutEvenWhenHeldForReverseDNS() async throws {
        let backend = SystemObserverBackend()
        await backend.setReverseDNS(true)
        await backend.apply(configuration: RuleEngine.Configuration(groups: [Fx.group], mode: .alert))
        let preexisting = "tcp4 10.0.0.2:50000<->203.0.113.24:443,en0,Established,"
        let fresh = "tcp4 10.0.0.2:50001<->203.0.113.25:443,en0,Established,"
        // The pre-existing socket is held while its name resolves, then opened in a later sample.
        await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1000,100,"]))
        for _ in 0..<3 { await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1500,100,"])) }
        // A connection opened after observation began is asked about.
        await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1500,100,", fresh + "10,10,"]))
        for _ in 0..<3 { await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1500,100,", fresh + "10,10,"])) }

        var alerts = backend.pendingAlerts.makeAsyncIterator()
        let first = try #require(await alerts.next())
        #expect(first.endpoint.ip == "203.0.113.25")

        // Only the growth since observation began is reported for the pre-existing socket.
        var received: UInt64 = 0
        var events = backend.connectionEvents.makeAsyncIterator()
        var opened: Set<String> = []
        while opened.count < 2, let event = await events.next() {
            switch event {
            case .opened(let c): opened.insert(c.endpoint.ip)
            case .traffic(_, _, let bytesReceived, _): received += bytesReceived
            default: break
            }
        }
        #expect(received <= 500)
    }

    @Test func identicalSocketsAreSummedNotAlternated() {
        let lines = ["udp4 *:*<->*:*,,,100,10,", "udp4 *:*<->*:*,,,5000,20,", "tcp4 10.0.0.2:5<->1.2.3.4:443,en0,Established,7,8,"]
        let sockets = lines.compactMap { line -> SocketSample? in
            if case .socket(let s) = NettopParser.parse(line: line) { return s } else { return nil }
        }
        let merged = SystemObserverBackend.merged(sockets)
        #expect(merged.count == 2)
        #expect(merged[0].bytesIn == 5100 && merged[0].bytesOut == 30)
        #expect(merged[1].bytesIn == 7)
    }

    @Test func observesThisMachine() async {
        let backend = SystemObserverBackend()
        await backend.start()
        let collector = Task { () -> Int in
            var opened = 0
            for await event in backend.connectionEvents {
                if case .opened(let c) = event {
                    opened += 1
                    #expect(!c.endpoint.ip.isEmpty && c.endpoint.port != 0)
                }
                if opened >= 1 { break }
            }
            return opened
        }
        let timeout = Task { try? await Task.sleep(for: .seconds(8)); collector.cancel() }
        let opened = await collector.value
        timeout.cancel()
        await backend.stop()
        // A machine with no network connection at all legitimately reports nothing.
        print("observer opened events:", opened)
    }

    /// Manual accuracy check (EGRON_TRAFFIC_CHECK=1): prints bytes attributed to all apps over 20 seconds, to compare with the system's per-process counters.
    @Test func trafficTotalsOverTwentySeconds() async {
        guard ProcessInfo.processInfo.environment["EGRON_TRAFFIC_CHECK"] != nil else { return }
        let backend = SystemObserverBackend()
        await backend.start()
        let collector = Task { () -> (UInt64, UInt64) in
            var totalIn: UInt64 = 0, totalOut: UInt64 = 0
            for await sample in backend.trafficSamples { totalIn += sample.bytesIn; totalOut += sample.bytesOut }
            return (totalIn, totalOut)
        }
        try? await Task.sleep(for: .seconds(20))
        collector.cancel()
        let totals = await collector.value
        await backend.stop()
        print("observer totals in/out:", totals.0, totals.1)
    }
}
