import Foundation
import Testing
@testable import EgronCore

@Suite("Command line") struct ControlTests {
    @Test func parsesTheCommandsAndNothingElse() {
        #expect(ControlRequest(arguments: ["status"]) == ControlRequest(command: .status))
        #expect(ControlRequest(arguments: ["rules", "list"]) == ControlRequest(command: .rulesList))
        #expect(ControlRequest(arguments: ["rules", "export"]) == ControlRequest(command: .rulesExport))
        #expect(ControlRequest(arguments: ["alerts", "list"]) == ControlRequest(command: .alertsList))
        #expect(ControlRequest(arguments: ["verify-audit"]) == ControlRequest(command: .verifyAudit))
        #expect(ControlRequest(arguments: ["block", "ads.example", "--ttl", "24h"]) == ControlRequest(command: .block, target: "ads.example", ttl: 86_400))
        for bad in [[], ["allow", "x.example"], ["block", "x.example"], ["block", "x.example", "--ttl", "0m"],
                    ["block", "x.example", "--ttl", "31d"], ["block", "not a host", "--ttl", "1h"], ["rules", "delete"]] {
            #expect(ControlRequest(arguments: bad) == nil, "\(bad)")
        }
    }

    @Test func answersOverAPrivateSocket() throws {
        let path = "/tmp/egron-\(UUID().uuidString.prefix(8)).sock"
        let server = try ControlServer(path: path) { request, reply in reply(ControlResponse(ok: true, output: request.command.rawValue)) }
        defer { server.stop() }
        #expect(try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int == 0o600)
        #expect(try ControlClient.send(ControlRequest(command: .status), to: path) == ControlResponse(ok: true, output: "status"))
        server.stop()
        #expect(throws: (any Error).self) { try ControlClient.send(ControlRequest(command: .status), to: path) }
    }

    /// The mask is shared by the whole process: narrowing it for the socket would break files other threads create.
    @Test func startingTheServerLeavesOtherThreadsPermissionsAlone() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("egron-mask-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let servers = Task.detached {
            for _ in 0..<400 {
                let path = "/tmp/egron-\(UUID().uuidString.prefix(8)).sock"
                try ControlServer(path: path) { _, reply in reply(ControlResponse(ok: true, output: "")) }.stop()
                unlink(path)
            }
        }
        var narrowed = 0
        for i in 0..<4_000 {
            let directory = root.appendingPathComponent("\(i)").path
            guard mkdir(directory, 0o755) == 0 else { continue }
            var info = stat()
            if stat(directory, &info) == 0, info.st_mode & S_IXUSR == 0 {
                narrowed += 1
                chmod(directory, 0o755)
            }
        }
        try await servers.value
        #expect(narrowed == 0)
    }
}

@Suite("Management profile") struct ManagementProfileTests {
    private let policy = ManagementPolicy(blocklistURLs: ["https://lists.example/a.txt"], defaultMode: .silentDeny,
                                          lockdownOnCritical: true, dnsBlockedSuffixes: ["ads.example"])

    @Test func roundTripsThroughAConfigurationProfile() throws {
        let data = try policy.profile()
        let plist = try #require(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        #expect(plist["PayloadType"] as? String == "Configuration")
        let read = try ManagementPolicy.read(data)
        #expect(read.policy == policy)
        #expect(read.ignored.isEmpty)
    }

    @Test func reportsWhatItDoesNotUnderstandAndRefusesPlainHTTP() throws {
        let plist: [String: Any] = ["PayloadType": "Configuration", "PayloadContent": [[
            "PayloadType": ManagementPolicy.payloadType, "SyslogTarget": "evil.example",
            "BlocklistURLs": ["http://lists.example/a.txt", "https://ok.example/b.txt"], "DefaultMode": "whatever",
        ]]]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        let read = try ManagementPolicy.read(data)
        #expect(read.policy.blocklistURLs == ["https://ok.example/b.txt"])
        #expect(read.policy.defaultMode == nil)
        #expect(read.ignored.sorted() == ["DefaultMode", "SyslogTarget", "http://lists.example/a.txt"])
        #expect(throws: (any Error).self) { try ManagementPolicy.read(Data("nonsense".utf8)) }
    }

    @Test func onlyEverTightensTheMode() {
        #expect(ManagementPolicy.stricter(.silentDeny, than: .alert))
        #expect(ManagementPolicy.stricter(.alert, than: .silentAllow))
        #expect(!ManagementPolicy.stricter(.silentAllow, than: .alert))
        #expect(!ManagementPolicy.stricter(.alert, than: .silentDeny))
    }
}
