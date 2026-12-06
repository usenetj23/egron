import Foundation
import Testing
@testable import EgronCore

/// Fake runner keyed on "executable arg1 arg2"; anything not stubbed exits 127.
private struct ScriptedSecurityRunner: SecurityCommandRunner {
    let replies: [String: (String, Int32)]
    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        let reply = replies[([executable] + args).joined(separator: " ")] ?? ("", 127)
        return (reply.0, reply.1)
    }
}

/// URLProtocol double answering every request with one canned reply and recording the URLs.
final class ProviderStubTransport: URLProtocol {
    nonisolated(unsafe) static var reply: (status: Int, body: Data) = (200, Data())
    nonisolated(unsafe) static var seen: [String] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.seen.append(request.url?.absoluteString ?? "")
        let response = HTTPURLResponse(url: request.url!, statusCode: Self.reply.status, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Self.reply.body)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ProviderStubTransport.self]
        return URLSession(configuration: config)
    }
}

/// URLProtocol double for the chat endpoint: records the URL and answers "ok".
final class ChatEndpointStub: URLProtocol {
    nonisolated(unsafe) static var seen: [String] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.seen.append(request.url?.absoluteString ?? "")
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(#"{"choices":[{"message":{"content":"ok"}}]}"#.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [ChatEndpointStub.self]
        return URLSession(configuration: config)
    }
}

@Suite("Network checks hardening", .serialized)
struct NetworkChecksHardeningTests {

    // MARK: Security checkup

    @Test("Wi-Fi: only the current network's security counts, not open networks nearby")
    func wifiIgnoresNearbyNetworks() {
        let profiler = """
        Wi-Fi:
              Interfaces:
                en0:
                  Status: Connected
                  Current Network Information:
                    HomeNet:
                      PHY Mode: 802.11ax
                      Security: WPA2 Personal
                  Other Local Wi-Fi Networks:
                    CoffeeShopGuest:
                      PHY Mode: 802.11n
                      Security: None
        """
        let runner = ScriptedSecurityRunner(replies: [
            "\(SecurityCheckCommands.networksetup) -getairportnetwork en0": ("Current Wi-Fi Network: HomeNet\n", 0),
            "\(SecurityCheckCommands.systemProfiler) SPAirPortDataType": (profiler, 0),
        ])
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .pass)
    }

    @Test("Wi-Fi: an open current network still fails when other networks are WPA2")
    func wifiOpenCurrentNetworkFails() {
        let profiler = """
                  Current Network Information:
                    CafeFree:
                      Security: None
                  Other Local Wi-Fi Networks:
                    HomeNet:
                      Security: WPA2 Personal
        """
        let runner = ScriptedSecurityRunner(replies: [
            "\(SecurityCheckCommands.networksetup) -getairportnetwork en0": ("Current Wi-Fi Network: CafeFree\n", 0),
            "\(SecurityCheckCommands.systemProfiler) SPAirPortDataType": (profiler, 0),
        ])
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .fail)
    }

    @Test("Firewall: State = 2 (block all incoming) passes")
    func firewallBlockAllPasses() {
        let runner = ScriptedSecurityRunner(replies: [
            "\(SecurityCheckCommands.socketfilterfw) --getglobalstate":
                ("Firewall is blocking all non-essential incoming connections. (State = 2)\n", 0),
        ])
        #expect(SecurityCheckup.applicationFirewallStatus(runner: runner).status == .pass)
    }

    @Test("Updates: the keys macOS writes, all on, pass; AutomaticCheckEnabled may be absent")
    func updatesRealKeysPass() {
        let out = """
        {
            AutomaticDownload = 1;
            AutomaticallyInstallMacOSUpdates = 1;
            ConfigDataInstall = 1;
            CriticalUpdateInstall = 1;
        }
        """
        let runner = ScriptedSecurityRunner(replies: [
            "\(SecurityCheckCommands.defaults) read \(SecurityCheckCommands.softwareUpdateDomain)": (out, 0),
        ])
        #expect(SecurityCheckup.automaticUpdatesStatus(runner: runner).status == .pass)
    }

    @Test("Updates: macOS installs turned off warn at medium severity")
    func updatesInstallOffWarns() {
        let out = """
        {
            AutomaticDownload = 1;
            AutomaticallyInstallMacOSUpdates = 0;
            CriticalUpdateInstall = 1;
        }
        """
        let runner = ScriptedSecurityRunner(replies: [
            "\(SecurityCheckCommands.defaults) read \(SecurityCheckCommands.softwareUpdateDomain)": (out, 0),
        ])
        let item = SecurityCheckup.automaticUpdatesStatus(runner: runner)
        #expect(item.status == .warn && item.severity == .medium)
        #expect(item.detail.contains("AutomaticallyInstallMacOSUpdates"))
    }

    private static let customSIP = """
    System Integrity Protection status: unknown (Custom Configuration).

    Configuration:
    \tApple Internal: disabled
    \tKext Signing: enabled
    \tFilesystem Protections: %@
    \tDebugging Restrictions: disabled
    \tNVRAM Protections: enabled
    """

    @Test("SIP: a custom configuration with filesystem protections on is a high warning")
    func sipCustomConfigurationWarns() {
        let out = Self.customSIP.replacingOccurrences(of: "%@", with: "enabled")
        let runner = ScriptedSecurityRunner(replies: ["\(SecurityCheckCommands.csrutil) status": (out, 0)])
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .warn && item.severity == .high)
    }

    @Test("SIP: a custom configuration with filesystem protections off fails critically")
    func sipCustomConfigurationWithoutFilesystemFails() {
        let out = Self.customSIP.replacingOccurrences(of: "%@", with: "disabled")
        let runner = ScriptedSecurityRunner(replies: ["\(SecurityCheckCommands.csrutil) status": (out, 0)])
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .fail && item.severity == .critical)
    }

    // MARK: Threat intel fetcher

    @Test("An unreadable 200 answer is an error, never a clean verdict", arguments: ThreatIntelProvider.allCases.filter { $0 != .none })
    func unreadableAnswerIsError(provider: ThreatIntelProvider) async {
        ProviderStubTransport.reply = (200, Data("<html>captive portal</html>".utf8))
        let verdict = await ThreatIntelFetcher(session: ProviderStubTransport.session())
            .check(ip: "8.8.8.8", provider: provider, apiKey: "k", baseURL: "http://opencti.example:8080")
        #expect(verdict.status == .error)
        #expect(verdict.failure == .other)
    }

    @Test("HTTP 429 and 401 are classified for the back-off")
    func failuresAreClassified() async {
        let fetcher = ThreatIntelFetcher(session: ProviderStubTransport.session())
        ProviderStubTransport.reply = (429, Data())
        #expect(await fetcher.check(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k").failure == .rateLimited)
        ProviderStubTransport.reply = (401, Data())
        #expect(await fetcher.check(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k").failure == .unauthorized)
        ProviderStubTransport.reply = (500, Data())
        #expect(await fetcher.check(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k").failure == .other)
    }

    @Test("OTX looks IPv6 addresses up under the IPv6 indicator path")
    func otxIPv6Path() async {
        ProviderStubTransport.reply = (200, Data(#"{"pulse_info":{"count":0,"pulses":[]}}"#.utf8))
        ProviderStubTransport.seen = []
        let verdict = await ThreatIntelFetcher(session: ProviderStubTransport.session())
            .check(ip: "2001:4860:4860::8888", provider: .otx, apiKey: "k")
        #expect(verdict.status == .clean)
        #expect(ProviderStubTransport.seen.last?.contains("/indicators/IPv6/2001:4860:4860::8888/") == true)
    }

    @Test("Local, private and shared-space addresses are never sent out")
    func localAddressesStayLocal() async {
        for ip in ["192.168.1.1", "10.0.0.2", "100.100.100.100", "100.64.0.1", "127.0.0.1", "0.0.0.0",
                   "fe80::1", "fd00::1", "::1", "::", "224.0.0.251", "not-an-ip"] {
            #expect(!ThreatIntelFetcher.isShareable(ip), "\(ip)")
        }
        for ip in ["8.8.8.8", "100.128.0.1", "2001:4860:4860::8888"] {
            #expect(ThreatIntelFetcher.isShareable(ip), "\(ip)")
        }
        ProviderStubTransport.seen = []
        let verdict = await ThreatIntelFetcher(session: ProviderStubTransport.session())
            .check(ip: "100.101.102.103", provider: .abuseipdb, apiKey: "k")
        #expect(verdict.status == .error)
        #expect(ProviderStubTransport.seen.isEmpty)
    }

    @Test("OpenCTI keeps only indicators whose pattern names this exact address")
    func openCTIExactAddress() async {
        let body = #"""
        {"data":{"stixCoreObjects":{"edges":[
          {"node":{"id":"1","name":"Other host","x_opencti_score":90,"pattern":"[ipv4-addr:value = '11.2.3.45']"}},
          {"node":{"id":"2","name":"This host","x_opencti_score":30,"pattern":"[ipv4-addr:value = '1.2.3.4/32']"}}
        ]}}}
        """#
        ProviderStubTransport.reply = (200, Data(body.utf8))
        let verdict = await ThreatIntelFetcher(session: ProviderStubTransport.session())
            .check(ip: "1.2.3.4", provider: .opencti, apiKey: "t", baseURL: "http://opencti.example:8080")
        #expect(verdict.status == .suspicious)
        #expect(verdict.score == 30)
        #expect(!verdict.detail.contains("Other host"))
        #expect(ThreatIntelFetcher.pattern("[ipv4-addr:value = '1.2.3.4']", mentions: "1.2.3.4"))
        #expect(!ThreatIntelFetcher.pattern("[ipv4-addr:value = '1.2.3.45']", mentions: "1.2.3.4"))
    }

    // MARK: Threat intel schedule

    private func verdict(_ ip: String, _ status: ThreatIntelVerdict.Status, failure: ThreatIntelVerdict.Failure? = nil,
                         at date: Date) -> ThreatIntelVerdict {
        ThreatIntelVerdict(ip: ip, provider: .abuseipdb, status: status, score: 0, detail: "", checkedAt: date, failure: failure)
    }

    @Test("A failed address backs off for an hour, then is due again")
    func failureBacksOff() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var schedule = ThreatIntelSchedule()
        #expect(schedule.isDue(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k", verdict: nil, now: t0))
        schedule.record(verdict("8.8.8.8", .error, failure: .other, at: t0), apiKey: "k", now: t0)
        #expect(!schedule.isDue(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k", verdict: nil, now: t0.addingTimeInterval(3_599)))
        #expect(schedule.isDue(ip: "1.1.1.1", provider: .abuseipdb, apiKey: "k", verdict: nil, now: t0.addingTimeInterval(60)))
        #expect(schedule.isDue(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k", verdict: nil, now: t0.addingTimeInterval(3_601)))
    }

    @Test("HTTP 429 pauses every check for that provider for an hour")
    func rateLimitPausesProvider() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var schedule = ThreatIntelSchedule()
        schedule.record(verdict("8.8.8.8", .error, failure: .rateLimited, at: t0), apiKey: "k", now: t0)
        #expect(!schedule.providerAvailable(.abuseipdb, apiKey: "k", now: t0.addingTimeInterval(1_800)))
        #expect(!schedule.isDue(ip: "1.1.1.1", provider: .abuseipdb, apiKey: "k", verdict: nil, now: t0.addingTimeInterval(1_800)))
        #expect(schedule.providerAvailable(.otx, apiKey: "k", now: t0.addingTimeInterval(1_800)))
        #expect(schedule.providerAvailable(.abuseipdb, apiKey: "k", now: t0.addingTimeInterval(3_601)))
    }

    @Test("HTTP 401 stops the provider until the API key changes")
    func rejectedKeyStopsUntilKeyChanges() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var schedule = ThreatIntelSchedule()
        schedule.record(verdict("8.8.8.8", .error, failure: .unauthorized, at: t0), apiKey: "bad", now: t0)
        #expect(!schedule.providerAvailable(.abuseipdb, apiKey: "bad", now: t0.addingTimeInterval(7 * 86_400)))
        #expect(schedule.providerAvailable(.abuseipdb, apiKey: "good", now: t0.addingTimeInterval(1)))
    }

    @Test("A successful verdict is fresh for 24 hours, then due again")
    func verdictsExpire() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        var schedule = ThreatIntelSchedule()
        let clean = verdict("8.8.8.8", .clean, at: t0)
        schedule.record(clean, apiKey: "k", now: t0)
        #expect(!schedule.isDue(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k", verdict: clean, now: t0.addingTimeInterval(23 * 3600)))
        #expect(schedule.isDue(ip: "8.8.8.8", provider: .abuseipdb, apiKey: "k", verdict: clean, now: t0.addingTimeInterval(24 * 3600 + 1)))
        // A verdict from another provider does not count for the current one.
        #expect(schedule.isDue(ip: "8.8.8.8", provider: .otx, apiKey: "k", verdict: clean, now: t0.addingTimeInterval(60)))
    }

    // MARK: AI explanations

    @Test("Loopback means this Mac: localhost, 127/8 and ::1, not .local names or LAN addresses")
    func loopbackDetection() {
        #expect(AlertExplainer.isLoopback("http://localhost:11434/v1"))
        #expect(AlertExplainer.isLoopback("http://127.0.0.1:8000"))
        #expect(AlertExplainer.isLoopback("http://127.1.2.3:8000"))
        #expect(AlertExplainer.isLoopback("http://[::1]:8000/v1"))
        #expect(!AlertExplainer.isLoopback("http://nas.local:11434/v1"))
        #expect(!AlertExplainer.isLoopback("http://192.168.1.20:11434/v1"))
        #expect(!AlertExplainer.isLoopback("http://0.0.0.0:8000"))
        #expect(!AlertExplainer.isLoopback("https://api.example.com/v1"))
    }

    @Test("Trailing slashes on the model address do not produce a double slash")
    func trailingSlashURL() async {
        let explainer = AlertExplainer(session: ChatEndpointStub.session())
        let request = ChatCompletion(model: "m", messages: [.init(role: "user", content: "hi")])
        _ = try? await explainer.complete(request, baseURL: "http://127.0.0.1:8000/v1/")
        #expect(ChatEndpointStub.seen.last == "http://127.0.0.1:8000/v1/chat/completions")
        _ = try? await explainer.complete(request, baseURL: "http://127.0.0.1:8000/")
        #expect(ChatEndpointStub.seen.last == "http://127.0.0.1:8000/v1/chat/completions")
    }

    // MARK: LAN tables

    @Test("Device list presence: a device seen just now is recent, one gone for 7 hours is not")
    func recentDevices() {
        let now = Date()
        let fresh = LanDevice(ip: "192.168.1.10", firstSeen: now, lastSeen: now)
        let gone = LanDevice(ip: "192.168.1.11", firstSeen: now.addingTimeInterval(-8 * 3600),
                             lastSeen: now.addingTimeInterval(-7 * 3600))
        #expect(LanDevices.recent([fresh, gone], within: 6 * 3600, now: now).map(\.ip) == ["192.168.1.10"])
        #expect(LanDevices.stale([fresh, gone], olderThan: 6 * 3600, now: now).map(\.ip) == ["192.168.1.11"])
    }

    @Test("arp: a MAC-shaped hostname is not taken as the device's MAC")
    func arpHostnameLooksLikeMAC() {
        let parsed = LanDevices.parseArpTable("aa-bb-cc-dd-ee-ff.lan (192.168.1.9) at 11:22:33:44:55:66 on en0 ifscope [ethernet]")
        #expect(parsed.devices.first?.mac == "11:22:33:44:55:66")
        #expect(parsed.devices.first?.hostname == "aa-bb-cc-dd-ee-ff.lan")
    }

    @Test("ndp: a neighbour with an empty zone parses instead of trapping")
    func ndpEmptyZone() {
        let parsed = LanDevices.parseNDPTable("fe80::1%   aa:bb:cc:dd:ee:ff   en0 1198s reachable")
        #expect(parsed.devices.first?.ip == "fe80::1")
    }

    @Test("Baseline merge reports whether it learned something worth saving")
    func baselineMergeReportsChanges() {
        let now = Date()
        var store = LanBaselineStore()
        let device = LanDevice(ip: "192.168.1.40", mac: "3c:22:fb:1a:2b:3c", firstSeen: now, lastSeen: now)
        let added = store.merge(live: [device], now: now)
        let refreshed = store.merge(live: [device], now: now.addingTimeInterval(60))
        var renamed = device
        renamed.hostname = "printer.local"
        let relabelled = store.merge(live: [renamed], now: now.addingTimeInterval(120))
        #expect(added)
        #expect(!refreshed)
        #expect(relabelled)
    }

    // MARK: Honeyport

    @Test("Honeyport: an empty UDP datagram is a hit")
    func honeyportEmptyDatagram() throws {
        let monitor = HoneyPortMonitor()
        let port = try monitor.start()
        defer { monitor.stop() }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let sent = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, nil, 0, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(sent == 0)
        usleep(50_000)
        #expect(monitor.poll().count == 1)
        #expect(monitor.poll().isEmpty)
    }
}
