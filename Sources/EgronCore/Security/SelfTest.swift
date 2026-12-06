import Foundation

public struct DiagnosticOutcome: Sendable, Equatable {
    public var passed: Bool
    public var detail: String

    public init(passed: Bool, detail: String) { self.passed = passed; self.detail = detail }
}

/// Checks of the detectors and decisions that need nothing from the user's data: each runs on its own temporary
/// file, port or configuration, so no real tripwire, rule or alert is touched.
public enum SelfTest {
    public static func canary() -> DiagnosticOutcome {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("egron-selftest-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let monitor = TripwireMonitor(directory: folder)
        do {
            guard let file = try monitor.ensureCanaries(count: 1).first else { return .init(passed: false, detail: "No canary was created") }
            guard monitor.scan().isEmpty else { return .init(passed: false, detail: "An untouched canary was reported") }
            try Data("changed".utf8).write(to: URL(fileURLWithPath: file.path))
            return monitor.scan().isEmpty
                ? .init(passed: false, detail: "A changed canary went unnoticed")
                : .init(passed: true, detail: "A changed file was reported")
        } catch {
            return .init(passed: false, detail: error.localizedDescription)
        }
    }

    public static func honeyPort() -> DiagnosticOutcome {
        let monitor = HoneyPortMonitor()
        guard let port = try? monitor.start(port: 0) else { return .init(passed: false, detail: "No port could be opened") }
        let sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sender >= 0 else { return .init(passed: false, detail: "No socket could be opened") }
        defer { close(sender) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        _ = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(sender, "x", 1, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        for _ in 0..<20 {
            if !monitor.poll().isEmpty { return .init(passed: true, detail: "A local packet was reported") }
            usleep(10_000)
        }
        return .init(passed: false, detail: "A local packet went unnoticed")
    }

    public static func dnsBlocking() async -> DiagnosticOutcome {
        struct Unreachable: DNSQueryTransport {
            func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data { throw CocoaError(.featureUnsupported) }
        }
        let engine = DNSProxyEngine(transport: Unreachable())
        engine.update(DNSProxySettings(blockedSuffixes: ["blocked.invalid"]))
        var query: [UInt8] = [0x45, 0x47, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in ["blocked", "invalid"] { query.append(UInt8(label.utf8.count)); query.append(contentsOf: label.utf8) }
        query.append(contentsOf: [0, 0, 1, 0, 1])
        let reply = await engine.resolve(Data(query), originalHost: "127.0.0.1", originalPort: 53)
        let refused = reply.flatMap { try? DNSPacket.parse($0) }?.responseCode == .notExistent
        return .init(passed: refused, detail: refused ? "A blocked name was refused" : "A blocked name was not refused")
    }

    public static func lockdown() -> DiagnosticOutcome {
        let engine = RuleEngine(RuleEngine.Configuration(mode: .silentAllow, lockdown: true))
        let app = AppIdentity(name: "Self test", bundleID: "io.egron.selftest", path: "/usr/bin/true", signing: .apple)
        let request = ConnectionRequest(app: app, endpoint: Endpoint(host: "example.com", ip: "203.0.113.1", port: 443, transport: .tcp),
                                        direction: .outgoing, interface: .wifi)
        let denied = engine.evaluate(request).action == .deny
        return .init(passed: denied, detail: denied ? "Lockdown refused an uncovered connection" : "Lockdown let a connection through")
    }
}
